"""Reject a newer glibc requirement in either installed executable."""
import re
import subprocess
import sys

for binary in sys.argv[1:]:
    symbols = subprocess.check_output(["readelf", "--version-info", binary], text=True)
    versions = {tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_(\d+\.\d+)", symbols)}
    if not versions or max(versions) > (2, 35):
        raise SystemExit(f"Unsupported glibc ABI in {binary}: {sorted(versions)}")
    print(f"{binary}: glibc <= 2.35")
