"""Record Docker CLI evidence as root for the presentation screenshot."""

import subprocess
from pathlib import Path

output = Path("/home/parallels/Desktop/IoT-Risk/presentation/docker_ps.txt")
output.parent.mkdir(parents=True, exist_ok=True)
result = subprocess.run(["docker", "ps", "--filter", "name=iot-scenario-sh05-status",
                         "--format", "{{.Names}}  {{.Status}}"],
                        check=True, capture_output=True, text=True)
assert "iot-scenario-sh05-status" in result.stdout
output.write_text(result.stdout, encoding="utf-8")
output.chmod(0o644)
print(result.stdout.strip())
