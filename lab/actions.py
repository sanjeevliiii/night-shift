"""What a person can do in the lab. Staff and attacker use the same functions,
so their log lines have the same shape."""
import base64
import http.client
import ipaddress
import json
import os
import random
import socket
import subprocess
import threading
import time
from urllib.parse import urlencode

import company

TARGETS = {"ssh": 22, "web": 8080, "files": 8080}


def target_address(name):
    """Only the lab's own containers may be contacted."""
    if name not in TARGETS:
        raise ValueError(f"{name!r} is not a lab container")
    address = socket.gethostbyname(name)
    if ipaddress.ip_address(address) not in ipaddress.ip_network(f"{company.SUBNET}.0/24"):
        raise ValueError(f"{name} is outside the lab network")
    return address


def own_addresses(last_parts):
    """Give this container extra addresses, one per pretend computer."""
    for last in last_parts:
        subprocess.run(["ip", "addr", "add", f"{company.ip(last)}/24", "dev", "eth0"], check=True)


def wait_for_servers():
    for name, port in TARGETS.items():
        for _ in range(120):
            try:
                socket.create_connection((target_address(name), port), 2).close()
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise SystemExit(f"{name} did not start")


def ssh(src, user, pw, command):
    env = {**os.environ, "LAB_PASSWORD": pw, "SSH_ASKPASS": "/usr/local/bin/askpass",
           "SSH_ASKPASS_REQUIRE": "force"}
    r = subprocess.run(
        ["ssh", "-b", company.ip(src), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR",
         "-l", user, target_address("ssh"), command],
        env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
    return r.returncode == 0


def http_call(src, name, method, path, body=None, headers=None):
    c = http.client.HTTPConnection(target_address(name), TARGETS[name], timeout=20,
                                   source_address=(company.ip(src), 0))
    try:
        c.request(method, path, body, headers or {})
        r = c.getresponse()
        return r.status, r.read(), r.getheader("Set-Cookie")
    finally:
        c.close()


def web_login(src, user, pw):
    status, _, cookie = http_call(src, "web", "POST", "/login", urlencode({"user": user, "password": pw}))
    return cookie.split(";")[0] if status == 200 else None


def web_page(src, cookie, path):
    return http_call(src, "web", "GET", path, headers={"Cookie": cookie})[0]


def get_file(src, user, path, pw=None):
    token = base64.b64encode(f"{user}:{pw or company.password(user)}".encode()).decode()
    status, body, _ = http_call(src, "files", "GET", path, headers={"Authorization": f"Basic {token}"})
    return status, body


def login(src, user, pw, service):
    return ssh(src, user, pw, "hostname") if service == "ssh" else bool(web_login(src, user, pw))


class Recorder:
    """Writes the answer key. It goes to a folder that Splunk and the AI never see."""

    def __init__(self, who):
        os.makedirs("/truth", exist_ok=True)
        self.f = open(f"/truth/{who}.jsonl", "a", buffering=1, encoding="utf-8")
        self.lock = threading.Lock()

    def episode(self, label, kind, work, src, users, **details):
        start = time.time()
        error = None
        try:
            work()
        except Exception as e:              # record it, so failed episodes can be left out openly
            error = f"{type(e).__name__}: {e}"
        row = {"label": label, "kind": kind, "src": company.ip(src), "users": sorted(users),
               "start": round(start, 3), "end": round(time.time(), 3), "error": error, **details}
        with self.lock:
            self.f.write(json.dumps(row) + "\n")


def run_schedule(jobs, r, latest):
    """Start each job at its own random moment. Jobs may overlap."""
    threads = [threading.Timer(r.uniform(15, latest), job) for job in jobs]
    for t in threads:
        t.start()
    return threads


def rng(name):
    return random.Random(f"{name}-{company.SEED}")
