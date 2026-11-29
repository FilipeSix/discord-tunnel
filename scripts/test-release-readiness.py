import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
VERSION = json.loads((ROOT / 'package.json').read_text())['version']

class ReleaseReadinessTests(unittest.TestCase):
    def run_gate(self, tag, passed=False):
        acceptance = json.loads((ROOT / 'docs/release-acceptance.json').read_text())
        for check in acceptance['checks'].values():
            check.update(status='passed' if passed else 'pending',
                         environment='UNIT TEST FIXTURE', testedAt='2026-11-29T09:00:00-03:00',
                         evidence='UNIT TEST ONLY - no actual desktop certification')
        with tempfile.TemporaryDirectory() as directory:
            path = pathlib.Path(directory) / 'acceptance.json'
            path.write_text(json.dumps(acceptance))
            return subprocess.run([sys.executable, str(ROOT / 'scripts/check-release-readiness.py'),
                                   f'refs/tags/{tag}', str(path)], capture_output=True, text=True)

    def test_pending_desktop_results_block_stable(self):
        result = self.run_gate(f'v{VERSION}')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Stable release blocked', result.stderr)

    def test_preview_remains_available(self):
        self.assertEqual(self.run_gate(f'v{VERSION}-linux-preview.2').returncode, 0)

    def test_documented_acceptance_allows_builds(self):
        self.assertEqual(self.run_gate(f'v{VERSION}', passed=True).returncode, 0)

    def test_mismatched_version_is_rejected(self):
        self.assertNotEqual(self.run_gate('v999.0.0', passed=True).returncode, 0)

if __name__ == '__main__':
    unittest.main()
