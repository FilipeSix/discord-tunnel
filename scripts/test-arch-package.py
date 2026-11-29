"""Validate pacman metadata, root ownership and unchanged release executables."""
import hashlib
import pathlib
import subprocess
import sys
import tarfile

package, deb = map(pathlib.Path, sys.argv[1:3])
architecture = sys.argv[3] if len(sys.argv) > 3 else 'x86_64'
version = sys.argv[4] if len(sys.argv) > 4 else '0.5.0-1'
assert architecture in {'x86_64', 'aarch64'}
expected = {
    'usr/bin/discord-tunnel', 'usr/bin/discord-tunnel-sing-box',
    'usr/lib/discord-tunnel/tun-helper', 'usr/lib/discord-tunnel/sing-box',
    'usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy',
}
deb_payload = subprocess.check_output(['bsdtar', '-tf', str(deb)], text=True).splitlines()
payload = [p for p in deb_payload if p.startswith('data.tar.')]
assert len(payload) == 1
unpack = subprocess.Popen(['bsdtar', '-xOf', str(deb), payload[0]], stdout=subprocess.PIPE)
original = {}
with tarfile.open(fileobj=unpack.stdout, mode='r|*') as archive:
    for member in archive:
        name = member.name.removeprefix('./')
        if name in expected:
            assert member.isfile()
            original[name] = hashlib.file_digest(archive.extractfile(member), 'sha256').hexdigest()
assert unpack.wait() == 0
assert original.keys() == expected
stream = subprocess.Popen(['zstd', '-dc', str(package)], stdout=subprocess.PIPE)
seen = set()
metadata = set()
with tarfile.open(fileobj=stream.stdout, mode='r|') as archive:
    for member in archive:
        name = member.name.removeprefix('./')
        assert not name.startswith('/') and '..' not in pathlib.PurePosixPath(name).parts
        assert member.uid == 0 and member.gid == 0, name
        assert not member.mode & 0o022, name
        if name in expected:
            assert member.isfile(), name
            assert member.mode & 0o777 == (0o644 if name.endswith('.policy') else 0o755), name
            digest = hashlib.file_digest(archive.extractfile(member), 'sha256').hexdigest()
            assert digest == original[name], f'Executable or policy changed: {name}'
            seen.add(name)
        if name in {'.PKGINFO', '.BUILDINFO', '.MTREE'}:
            metadata.add(name)
        if name == '.PKGINFO':
            info = archive.extractfile(member).read().decode()
            for value in ['pkgname = discord-tunnel-bin', f'pkgver = {version}', f'arch = {architecture}', 'depend = polkit', 'depend = iproute2']:
                assert value in info, value
assert stream.wait() == 0
assert seen == expected
assert metadata == {'.PKGINFO', '.BUILDINFO', '.MTREE'}
assert original['usr/lib/discord-tunnel/sing-box'] == original['usr/bin/discord-tunnel-sing-box']
print('pacman archive: metadata, root permissions and payload hashes verified')
