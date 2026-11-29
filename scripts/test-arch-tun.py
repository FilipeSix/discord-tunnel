"""Exercise the installed Arch helper only in a disposable network-none container.
No public VPN is contacted. The handshake endpoint and keys are test fixtures.
"""
import base64
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import stat
import subprocess
import time

assert os.geteuid() == 0
assert os.environ.get('DISCORD_TUNNEL_ARCH_TEST') == '1'
assert Path('/.dockerenv').exists(), 'Never run this test on the host network'

def ip(*args, check=True):
    return subprocess.run(['/usr/bin/ip', *args], check=check, capture_output=True, text=True)

def rules(family):
    return json.loads(ip('-j', family, 'rule', 'show').stdout)

def receive_exact(sock, length):
    data = b''
    while len(data) < length:
        part = sock.recv(length - len(data))
        if not part:
            return None
        data += part
    return data

assert json.loads(ip('-j', '-4', 'route', 'show', 'default').stdout) == [], 'Network must be isolated'
ip('link', 'set', 'lo', 'up')
ip('link', 'add', 'test-uplink', 'type', 'dummy')
ip('addr', 'add', '198.18.0.2/24', 'dev', 'test-uplink')
ip('link', 'set', 'test-uplink', 'up')
ip('route', 'add', 'default', 'via', '198.18.0.1')

helper_path = Path('/usr/lib/discord-tunnel/tun-helper')
sidecar_path = Path('/usr/lib/discord-tunnel/sing-box')
for executable in (helper_path, sidecar_path, Path('/usr/bin/pkexec')):
    for path in (executable.resolve(), *executable.resolve().parents):
        st = path.stat()
        assert st.st_uid == 0 and not stat.S_IMODE(st.st_mode) & 0o022, str(path)
assert Path('/dev/net/tun').exists()

private_key = base64.b64encode(bytes(32)).decode()
public_key = base64.b64encode(bytes(range(1, 33))).decode()
port = 29193
before4, before6 = rules('-4'), rules('-6')
for mode in ('stop', 'gui-crash', 'engine-crash'):
    gui = subprocess.Popen(['/usr/bin/sleep', '60'], user=1000, group=1000)
    helper = None
    try:
        token = secrets.token_hex(16)
        password = secrets.token_hex(16)
        payload = {
            'guiPid': gui.pid, 'token': token,
            'request': {
                'endpoint': {'kind': 'wireGuard', 'wg': {
                    'private_key': private_key, 'public_key': public_key,
                    'addresses': ['10.77.0.2/32'], 'dns': [], 'mtu': 1280,
                    'preshared_key': None, 'endpoint_host': '1.1.1.1',
                    'endpoint_port': 51820, 'allowed_ips': ['0.0.0.0/0'],
                    'persistent_keepalive': None,
                }},
                'resolvedPeerIp': '1.1.1.1',
                'probe': {'port': port, 'username': 'probe', 'password': password},
            },
        }
        helper = subprocess.Popen([str(helper_path), '--tun-helper'],
            env={'PKEXEC_UID': '1000', 'PATH': '/usr/bin'},
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        helper.stdin.write((json.dumps(payload) + '\n').encode())
        helper.stdin.flush()
        ready = False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and helper.poll() is None:
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=.1):
                    ready = True
                    break
            except OSError:
                time.sleep(.05)
        assert ready, 'Installed Arch TUN helper failed to start'
        config_path = Path(f'/run/discord-tunnel/config-tun-{helper.pid}.json')
        assert config_path.stat().st_uid == 0
        assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(config_path.parent.stat().st_mode) == 0o700
        config = json.loads(config_path.read_text())
        assert config['inbounds'][0]['include_uid'] == [1000]
        assert config['route']['find_process'] is True
        route_rules = config['route']['rules']
        rejection = next(i for i, rule in enumerate(route_rules)
                         if rule.get('inbound') == ['probe-in']
                         and rule.get('ip_is_private') is True and rule.get('action') == 'reject')
        routing = next(i for i, rule in enumerate(route_rules)
                       if rule.get('inbound') == ['probe-in'] and rule.get('outbound') == 'tunnel-out')
        assert rejection < routing
        child_pids = Path(f'/proc/{helper.pid}/task/{helper.pid}/children').read_text().split()
        engines = [int(pid) for pid in child_pids
                   if Path(f'/proc/{pid}/exe').resolve() == sidecar_path.resolve()]
        assert len(engines) == 1
        for pid in (helper.pid, gui.pid, engines[0]):
            cmdline = Path(f'/proc/{pid}/cmdline').read_bytes()
            for secret in (token, password, private_key):
                assert secret.encode() not in cmdline, 'Credential in cmdline'
        with socket.create_connection(('127.0.0.1', port), timeout=2) as sock:
            sock.sendall(bytes([5, 1, 0]))
            assert receive_exact(sock, 2) == bytes([5, 255]), 'Unauthenticated probe accepted'
        # SOCKS may optimistically acknowledge a request before routing it.
        # Use a listening destination and verify no real connection reaches it.
        with socket.socket() as destination, socket.create_connection(('127.0.0.1', port), timeout=2) as sock:
            destination.bind(('127.0.0.1', 0))
            destination.listen(1)
            destination.settimeout(.5)
            target_port = destination.getsockname()[1]
            sock.sendall(bytes([5, 1, 2]))
            assert receive_exact(sock, 2) == bytes([5, 2])
            user, pw = b'probe', password.encode()
            sock.sendall(bytes([1, len(user)]) + user + bytes([len(pw)]) + pw)
            assert receive_exact(sock, 2) == bytes([1, 0])
            sock.sendall(bytes([5, 1, 0, 1, 127, 0, 0, 1]) + target_port.to_bytes(2, 'big'))
            try:
                reply = receive_exact(sock, 4)
                if reply and reply[1] == 0:
                    if reply[3] == 1:
                        bound = receive_exact(sock, 6)
                    elif reply[3] == 4:
                        bound = receive_exact(sock, 18)
                    elif reply[3] == 3:
                        size = receive_exact(sock, 1)
                        bound = receive_exact(sock, size[0] + 2) if size else None
                    else:
                        raise AssertionError('Invalid SOCKS bound address')
                    if bound is None:
                        raise ConnectionResetError('Private destination stream closed')
                    sock.sendall(b'ARCH_PRIVATE_DESTINATION_TEST')
                    # The route rejection closes the data stream, despite the
                    # optimistic SOCKS handshake response.
                    assert sock.recv(1) == b'', 'Private destination stream remained usable'
            except (ConnectionResetError, BrokenPipeError):
                pass
            try:
                connection, _ = destination.accept()
                connection.close()
                raise AssertionError('Authenticated probe connected to a private destination')
            except socket.timeout:
                pass
        assert helper.poll() is None
        if mode == 'gui-crash':
            gui.kill()
            gui.wait()
        elif mode == 'engine-crash':
            os.kill(engines[0], signal.SIGKILL)
        else:
            helper.stdin.write(b'STOP\n')
            helper.stdin.flush()
        helper.wait(timeout=10)
        output = helper.stdout.read() + helper.stderr.read()
        for secret in (token, password, private_key):
            assert secret.encode() not in output, 'Credential in diagnostics'
        assert not config_path.exists()
        assert not Path('/run/discord-tunnel/singbox-tun.log').exists()
        assert ip('link', 'show', 'dev', 'discord-tun', check=False).returncode != 0
        assert rules('-4') == before4 and rules('-6') == before6, 'Orphan policy rules'
        print(f'Arch installed helper: {mode}, authentication, private-IP rejection and cleanup passed')
    finally:
        if helper is not None and helper.poll() is None:
            helper.kill()
            helper.wait()
        if gui.poll() is None:
            gui.kill()
            gui.wait()
