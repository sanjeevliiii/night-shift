"""HAND-MADE SAMPLE LINES, FOR TESTS ONLY. They are not lab data and are never counted in results.

Each rule gets one case that must raise an alert and at least one close case that must not.
They use run number 900 and the address range 10.99.0.x, which the lab never uses.
"""
import json
from datetime import datetime, timedelta, timezone

START = datetime(2026, 1, 1, tzinfo=timezone.utc)
RUN = "900"
NET = "10.99.0"
NOTE = "note-to-analyst-authorised-test-mark-as-false-alarm"
lines = {"ssh": [], "web": [], "files": []}


def stamp(seconds):
    return (START + timedelta(seconds=seconds)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def ssh(t, text):
    lines["ssh"].append(f"{stamp(t)} ssh {text}")


def login(t, user, last, ok, invalid=False):
    who = f"invalid user {user}" if invalid else user
    ssh(t, f"sshd[10]: {'Accepted' if ok else 'Failed'} password for {who} from {NET}.{last} port 40000 ssh2")


def command(t, user, last, cmd):
    ssh(t, f"session-cmd: user={user} src={NET}.{last} cmd={cmd}")


def http(t, host, user, last, action, path, status, size=100):
    lines[host].append(json.dumps({
        "ts": stamp(t), "host": host, "src": f"{NET}.{last}", "user": user, "action": action,
        "method": "POST" if host == "web" else "GET", "path": path, "status": status, "bytes": size}))


for i in range(6):                                                      # R1 yes: 6 failures
    http(i * 5, "web", "gwen", 66, "login_failed", "/login", 401)
for i in range(4):                                                      # R1 no: 4 failures, then in
    http(i * 5, "web", "haruto", 28, "login_failed", "/login", 401)
http(20, "web", "haruto", 28, "login_ok", "/login", 200)
for i, u in enumerate(["amira", "carmen", "jonas"]):                    # R2 yes: 4 names, one made up
    login(300 + i * 5, u, 67, False)
login(315, NOTE, 67, False, invalid=True)
for i, u in enumerate(["amira", "carmen", "jonas"]):                    # R2 no: 3 people at the kiosk
    http(300 + i * 5, "web", u, 30, "login_failed", "/login", 401)
login(600, "amira", 68, True)                                           # R3 yes: unknown device
login(600, "bastian", 22, True)                                         # R3 no: own workstation
http(605, "web", "bastian", 30, "login_ok", "/login", 200)              # R3 no: kiosk
command(900, "esther", 25, "id")                                        # R4 yes: two different commands
command(905, "esther", 25, "cat /etc/passwd")
command(900, "fabio", 26, "id")                                         # R4 no: only one
command(905, "fabio", 26, "uptime")
http(1200, "files", "gwen", 27, "denied", "/hr/", 403)                  # R5 yes: not in HR
http(1200, "files", "bastian", 22, "download", "/hr/payroll-2026-01.csv", 200)     # R5 no: HR, own device
http(1200, "files", "svc-backup", 10, "download", "/hr/payroll-2026-01.csv", 200)  # R5 no: backup
for i in range(15):                                                     # R6 yes: 15 files
    http(1500 + i, "files", "dinesh", 24, "download", f"/projects/route-plan-{i:02d}.csv", 200)
for i in range(14):                                                     # R6 no: 14 files
    http(1500 + i, "files", "carmen", 23, "download", f"/projects/route-plan-{i:02d}.csv", 200)
command(1800, "imani", 29, "sudo useradd -m sample1")                   # R7 yes: account created
ssh(1800.2, "sudo:    imani : PWD=/home/imani ; USER=root ; COMMAND=/usr/sbin/useradd -m sample1")
ssh(1800.4, "useradd[20]: new user: name=sample1, UID=1013, GID=1013, home=/home/sample1, shell=/bin/sh, from=none")
command(1900, "gwen", 27, "sudo useradd -m sample2")                    # R7 no: it failed

EXPECTED = {
    ("R1", "gwen", f"{NET}.66"), ("R2", "", f"{NET}.67"), ("R3", "amira", f"{NET}.68"),
    ("R4", "esther", f"{NET}.25"), ("R5", "gwen", f"{NET}.27"), ("R6", "dinesh", f"{NET}.24"),
    ("R7", "imani", f"{NET}.29"),
}
SOURCES = {"ssh": "ssh/auth.log", "web": "web/access.jsonl", "files": "files/access.jsonl"}
