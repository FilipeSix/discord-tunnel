"""Do not promote a preview to stable solely because its builds passed."""
import datetime
import json
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parents[1]
version = json.loads((root / 'package.json').read_text(encoding='utf-8'))['version']
ref = sys.argv[1] if len(sys.argv) > 1 else ''
if not ref.startswith('refs/tags/'):
    print('Build/check only; no release tag requested.')
    raise SystemExit(0)
tag = ref.removeprefix('refs/tags/')
if not re.fullmatch(rf'v{re.escape(version)}(?:-[0-9A-Za-z.-]+)?', tag):
    raise SystemExit('Release tag must match the version in package.json.')
if '-' in tag:
    print('Preview tag: desktop acceptance remains explicitly pending.')
    raise SystemExit(0)
acceptance_path = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else root / 'docs/release-acceptance.json'
acceptance = json.loads(acceptance_path.read_text(encoding='utf-8'))
required = {
    'windows_voice_and_go_live_10min', 'linux_native_voice_and_go_live_10min',
    'linux_flatpak_voice_and_go_live_10min', 'split_tunneling_and_cleanup',
    'two_linux_desktop_distros_and_wayland', 'polkit_and_keyring_desktop',
}
assert acceptance['version'] == version
pending = []
for name in sorted(required):
    check = acceptance.get('checks', {}).get(name, {})
    try:
        date = datetime.datetime.fromisoformat(check.get('testedAt', ''))
        valid = date.tzinfo is not None
    except ValueError:
        valid = False
    if (check.get('status') != 'passed' or not valid
            or not check.get('environment', '').strip() or not check.get('evidence', '').strip()):
        pending.append(name)
if pending:
    raise SystemExit('Stable release blocked; desktop acceptance pending: ' + ', '.join(pending))
print('Documented desktop acceptance complete. Automated build checks must still pass.')
