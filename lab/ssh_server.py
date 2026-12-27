"""Creates the staff accounts, starts the system log, then runs the real OpenSSH server.

sshd, sudo, useradd and session-log all write to /dev/log, as on a normal Linux server.
This program plays the part of syslog: it adds the time and appends each line to a file.
"""
import os
import re
import socket
import subprocess
import threading
from datetime import datetime, timezone

import company

LOG = "/logs/ssh/auth.log"
PRIORITY = re.compile(rb"^<\d+>(?:[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d )?")


def syslog(sock):
    with open(LOG, "ab", buffering=0) as f:
        while True:
            line = PRIORITY.sub(b"", sock.recv(8192)).rstrip(b"\n\0").replace(b"\n", b" ")
            now = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            f.write(f"{now} ssh ".encode() + line + b"\n")


def run(*args, **kw):
    subprocess.run(args, check=True, **kw)


for user, (role, _) in company.EVERYONE.items():
    run("useradd", "-m", "-s", "/bin/sh", user)
    run("chpasswd", input=f"{user}:{company.password(user)}\n", text=True)
    if role == "admin":
        run("usermod", "-aG", "sudo", user)
with open("/etc/sudoers.d/lab", "w") as f:
    f.write("%sudo ALL=(ALL) NOPASSWD: ALL\n")
run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/etc/ssh/ssh_host_ed25519_key")

# Start logging only after setup, so creating the staff does not look like an event.
os.makedirs(os.path.dirname(LOG), exist_ok=True)
sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.bind("/dev/log")
os.chmod("/dev/log", 0o666)
threading.Thread(target=syslog, args=(sock,), daemon=True).start()
subprocess.run(["/usr/sbin/sshd", "-D"])
