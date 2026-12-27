"""Checks, while a run is going, that the lab network has no way out and opens no port on the host.

  python tests/check_isolation.py 100
"""
import subprocess
import sys

name = f"nightshift-{sys.argv[1]}"
PROBE = """
import socket
for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53), ("host.docker.internal", 11434)):
    try:
        socket.create_connection((host, port), 3).close(); print("REACHED", host)
    except OSError as e:
        print("blocked", host, type(e).__name__)
"""


def docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True).stdout.strip()


print("internal network:", docker("network", "inspect", f"{name}_office", "--format", "{{.Internal}}"))
bad = False
for service in ("ssh", "web", "files", "staff", "attacker"):
    ports = docker("port", f"{name}-{service}-1")
    result = docker("exec", f"{name}-{service}-1", "python", "-c", PROBE)
    bad |= bool(ports) or "REACHED" in result or not result
    print(f"{service}: host ports: {ports or 'none'}; {result.replace(chr(10), '; ')}")
sys.exit(bad)
