"""Find the library test executable in Cargo's stable JSON message format."""
import json
import sys

paths = []
for line in sys.stdin:
    artifact = json.loads(line)
    if (artifact.get("reason") == "compiler-artifact"
            and artifact.get("executable")
            and artifact["profile"]["test"]
            and artifact["target"]["name"] == "discord_tunnel_lib"):
        paths.append(artifact["executable"])
if len(paths) != 1:
    raise SystemExit(f"Expected one library test executable, found {len(paths)}")
print(paths[0])
