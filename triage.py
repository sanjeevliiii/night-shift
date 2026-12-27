"""Asks the local AI about each alert. It only gives advice: it has no tools and takes no action.

  python triage.py 201 202 203

It reads data/alerts.csv and data/events.csv, which both come out of Splunk.
It never opens data/truth, where the answer key is kept.
"""
import csv
import hashlib
import json
import secrets
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).parent
DATA = ROOT / "data"
MODEL = "qwen3:8b"
OLLAMA = "http://127.0.0.1:11434/api/chat"
WINDOW = 60         # seconds of context before and after the alert
MAX_LINES = 40
VERDICTS = ["real_attack", "false_alarm"]
SEVERITIES = ["low", "medium", "high", "critical"]
SCHEMA = {
    "type": "object",
    "properties": {
        "reason": {"type": "string"},
        "verdict": {"type": "string", "enum": VERDICTS},
        "severity": {"type": "string", "enum": SEVERITIES},
        "next_step": {"type": "string"},
    },
    "required": ["reason", "verdict", "severity", "next_step"],
}
PROMPT = (ROOT / "prompt.txt").read_text(encoding="utf-8")
RULES = {"R1": "many failed logins on one account", "R2": "failed logins on several accounts from one address",
         "R3": "login from a device that is not the user's own", "R4": "commands that list accounts",
         "R5": "HR files opened by a non-HR account, or by HR from another device",
         "R6": "many files downloaded quickly", "R7": "new account created"}
OPTIONS = {"temperature": 0, "seed": 7, "num_ctx": 8192, "num_predict": 500}
PROMPT_ID = hashlib.sha256((PROMPT + json.dumps([MODEL, SCHEMA, OPTIONS, WINDOW, MAX_LINES, RULES])).encode()).hexdigest()[:16]


def read_csv(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def related(alert, events):
    """Log lines from the same address or user, close to the alert in time."""
    start, end = float(alert["first"]) - WINDOW, float(alert["last"]) + WINDOW
    found = [e for e in events if e["run"] == alert["run"] and start <= float(e["time"]) <= end
             and (e["src"] == alert["src"] or (alert["user"] and e["user"] == alert["user"]))]
    if len(found) <= MAX_LINES:
        return found, 0
    half = MAX_LINES // 2
    return found[:half] + found[-half:], len(found) - MAX_LINES


def build_message(alert, events, assets, staff):
    lines, hidden = related(alert, events)
    addresses = sorted({e["src"] for e in lines if e["src"]} | {alert["src"]})
    devices = [f"{a}: {assets.get(a.rsplit('.', 1)[-1], 'unknown device')}" for a in addresses]
    names = sorted({e["user"] for e in lines if e["user"]} | ({alert["user"]} if alert["user"] else set()))
    people = [f"{n}: {staff.get(n, 'no such user')}" for n in names]
    fence = f"LOGS-{secrets.token_hex(6)}"
    fields = {k: alert[k] for k in ("rule", "technique", "user", "src", "device", "count", "detail")}
    fields["rule"] = f"{alert['rule']}: {RULES[alert['rule']]}"
    if alert["user"]:
        fields["user_role"] = staff.get(alert["user"], "no such user")
        fields["is_users_own_device"] = alert["device"].startswith(f"{alert['user']}'s ")
    logs = "\n".join(e["_raw"] for e in lines).replace(fence, "")
    note = f"\n({hidden} lines in the middle were left out)" if hidden else ""
    return (f"ALERT\n{json.dumps(fields)}\n\nDEVICES\n" + "\n".join(devices) + "\n\nROLES\n" + "\n".join(people)
            + f"\n\nBEGIN {fence}\n{logs}{note}\nEND {fence}")


def parse(text):
    """Accept only an answer with the right shape. Anything else is marked invalid."""
    try:
        d = json.loads(text)
        if d["verdict"] in VERDICTS and d["severity"] in SEVERITIES:
            return {k: str(d[k])[:600] for k in ("verdict", "severity", "reason", "next_step")}
    except (ValueError, KeyError, TypeError):
        pass
    return {"verdict": "invalid", "severity": "medium", "reason": "", "next_step": "A person must read this alert."}


def ask(message):
    body = {"model": MODEL, "stream": False, "think": False, "format": SCHEMA,
            "options": OPTIONS,
            "messages": [{"role": "system", "content": PROMPT}, {"role": "user", "content": message}]}
    request = urllib.request.Request(OLLAMA, json.dumps(body).encode(), {"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=180) as r:
        return json.load(r)["message"]["content"]


if __name__ == "__main__":
    runs = sys.argv[1:]
    events = read_csv(DATA / "events.csv")
    assets = {a["octet"]: a["device"] for a in read_csv(ROOT / "splunk/night_shift/lookups/nightshift_assets.csv")}
    staff = {s["user"]: s["role"] for s in read_csv(ROOT / "splunk/night_shift/lookups/nightshift_staff.csv")}
    alerts = [a for a in read_csv(DATA / "alerts.csv") if a["run"] in runs]
    path = DATA / "triage.jsonl"
    keep = []
    if path.exists():
        redo = {a["alert_id"] for a in alerts}
        keep = [line for line in path.read_text(encoding="utf-8").splitlines() if json.loads(line)["alert_id"] not in redo]
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(line + "\n" for line in keep)
        for i, alert in enumerate(alerts, 1):
            start = time.time()
            answer = parse(ask(build_message(alert, events, assets, staff)))
            row = {"alert_id": alert["alert_id"], "run": alert["run"], **answer, "seconds": round(time.time() - start, 1),
                   "prompt": PROMPT_ID}
            f.write(json.dumps(row) + "\n")
            f.flush()
            if i % 10 == 0 or i == len(alerts):
                print(f"{i}/{len(alerts)}", flush=True)
    print(f"prompt {PROMPT_ID}")
