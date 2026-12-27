"""The staff portal (web) and the file server (files). Usage: python http_servers.py web|files"""
import base64
import hmac
import json
import os
import random
import secrets
import sys
import threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import company

KIND = sys.argv[1]
LOG = f"/logs/{KIND}/access.jsonl"
os.makedirs(os.path.dirname(LOG), exist_ok=True)
log_file = open(LOG, "a", buffering=1, encoding="utf-8")
log_lock = threading.Lock()
sessions = {}


def check(user, pw):
    return user in company.EVERYONE and hmac.compare_digest(pw.encode(), company.password(user).encode())


def make_files():
    """Fake company files, the same for a given seed."""
    r = random.Random(f"files-{company.SEED}")
    files = {}

    def add(path, rows):
        lines = [f"{i},{r.choice(company.WORDS)}-{r.randint(1000, 9999)},{r.randint(1, 99999)}" for i in range(rows)]
        files[path] = ("FICTIONAL LAB DATA\n" + "\n".join(lines) + "\n").encode()

    for i in range(1, 61):
        add(f"/projects/route-plan-{i:02d}.csv", r.randint(100, 4000))
    for i in range(1, 21):
        add(f"/finance/invoices-{i:02d}.csv", r.randint(100, 3000))
    for i in range(1, 13):
        add(f"/hr/payroll-2026-{i:02d}.csv", r.randint(500, 3000))
    for user in company.STAFF:
        add(f"/hr/contract-{user}.txt", r.randint(100, 500))
        add(f"/hr/review-{user}.txt", r.randint(50, 300))
    return files


FILES = make_files() if KIND == "files" else {}
CAN_READ = {
    "hr": ("/hr/", "/projects/"),
    "finance": ("/finance/", "/projects/"),
    "backup": ("/hr/", "/finance/", "/projects/"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def finish_request(self, status, body=b"", user=None, action="request", cookie=None):
        event = {
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "host": KIND, "src": self.client_address[0], "user": user, "action": action,
            "method": self.command, "path": self.path[:300], "status": status, "bytes": len(body),
        }
        with log_lock:
            log_file.write(json.dumps(event) + "\n")
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        if status == 401:
            self.send_header("WWW-Authenticate", 'Basic realm="files"')
        if cookie:
            self.send_header("Set-Cookie", f"sid={cookie}; HttpOnly; SameSite=Strict")
        self.end_headers()
        self.wfile.write(body)

    # --- staff portal ---
    def do_POST(self):
        size = min(int(self.headers.get("Content-Length") or 0), 10000)
        form = parse_qs(self.rfile.read(size).decode("utf-8", "replace"))
        if KIND != "web" or self.path != "/login":
            return self.finish_request(404)
        user, pw = form.get("user", [""])[0][:200], form.get("password", [""])[0]
        if not check(user, pw):
            return self.finish_request(401, b"Wrong user name or password", user, "login_failed")
        sid = secrets.token_hex(16)
        sessions[sid] = user
        self.finish_request(200, b"Welcome", user, "login_ok", sid)

    def do_GET(self):
        if self.path == "/health":
            self.send_response(200)
            self.send_header("Content-Length", "0")
            return self.end_headers()
        return self.portal() if KIND == "web" else self.files()

    def portal(self):
        user = sessions.get(self.headers.get("Cookie", "").removeprefix("sid="))
        if not user:
            return self.finish_request(403, b"Please log in")
        self.finish_request(200, f"{self.path} for {user}".encode(), user, "page_view")

    # --- file server ---
    def files(self):
        try:
            scheme, _, value = self.headers.get("Authorization", "").partition(" ")
            user, _, pw = base64.b64decode(value).decode().partition(":")
        except ValueError:
            scheme, user, pw = "", "", ""
        if scheme != "Basic" or not check(user, pw):
            return self.finish_request(401, b"", user or None, "auth_failed")
        role = company.EVERYONE[user][0]
        if not self.path.startswith(CAN_READ.get(role, ("/projects/",))):
            return self.finish_request(403, b"Not allowed", user, "denied")
        if self.path.endswith("/"):
            names = "\n".join(p for p in FILES if p.startswith(self.path))
            return self.finish_request(200, names.encode(), user, "list")
        if self.path not in FILES:
            return self.finish_request(404, b"", user, "missing")
        self.finish_request(200, FILES[self.path], user, "download")


ThreadingHTTPServer(("0.0.0.0", 8080), Handler).serve_forever()
