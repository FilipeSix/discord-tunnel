"""Render the AUR template using a locally verified release checksum manifest.
Usage: python scripts/update-aur.py 0.5.0 /path/to/SHA256SUMS.txt [v0.5.0-linux-preview.1]
This never obtains an unpinned binary hash from the package at build time.
"""
import pathlib
import re
import sys

version, manifest_path, *release_tag = sys.argv[1:]
if not re.fullmatch(r'\d+\.\d+\.\d+', version):
    raise SystemExit('Expected a stable numeric version')
tag = release_tag[0] if release_tag else f'v{version}'
if len(release_tag) > 1 or not re.fullmatch(r'v[0-9A-Za-z._-]+', tag):
    raise SystemExit('Invalid release tag')
manifest = pathlib.Path(manifest_path).read_text(encoding='utf-8-sig').splitlines()
entries = {}
for line in manifest:
    digest, name = line.split(maxsplit=1)
    if not re.fullmatch(r'[0-9a-fA-F]{64}', digest):
        raise SystemExit('Invalid checksum')
    entries[name.lstrip('* ')] = digest.lower()
path = pathlib.Path(__file__).resolve().parents[1] / 'packaging/aur/PKGBUILD'
text = path.read_text(encoding='utf-8')
text = re.sub(r'^pkgver=.*$', f'pkgver={version}', text, flags=re.M)
text = re.sub(r'^_release_tag=.*$', f"_release_tag='{tag}'", text, flags=re.M)
for arch, debarch in [('x86_64', 'amd64'), ('aarch64', 'arm64')]:
    filename = f'discord-tunnel_{version}_{debarch}.deb'
    digest = entries.get(filename)
    if digest is None:
        raise SystemExit(f'Missing pinned release asset: {filename}')
    text = re.sub(rf"^sha256sums_{arch}=.*$", f"sha256sums_{arch}=('{digest}')", text, flags=re.M)
path.write_text(text, encoding='utf-8', newline='\n')
print('Updated pinned sources. Regenerate packaging/aur/.SRCINFO with makepkg --printsrcinfo.')
