"""Runs the lab and collects the alerts.

  python lab.py build                 build the lab image
  python lab.py run 201 202 203       run one company per seed, at the same time
  python lab.py splunk                start Splunk, install the rules, load the logs
  python lab.py alerts                run the rules and save alerts and events
  python lab.py freeze 100            record the exact rules and prompt, and which run they were tuned on
  python lab.py final 201 202 203     new runs with the frozen rules: run, load, triage, score, write reports
"""
import csv
import hashlib
import io
import json
import os
import secrets
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).parent
DATA = ROOT / "data"
SPLUNK = "nightshift-splunk"
APP = "/opt/splunk/etc/apps/night_shift"
STARTING = threading.Lock()      # start companies one by one; they still run side by side
RULES = [line[1:-1] for line in (ROOT / "splunk/night_shift/default/savedsearches.conf")
         .read_text(encoding="utf-8").splitlines() if line.startswith("[R")]


def docker(*args, check=True, env=None):
    r = subprocess.run(["docker", *args], cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", env={**os.environ, **(env or {})})
    if check and r.returncode:
        raise SystemExit(f"docker {' '.join(args[:4])} failed:\n{r.stderr or r.stdout}")
    return r.stdout.strip()


def run_company(seed, duration):
    logs, truth = DATA / "logs" / f"run-{seed}", DATA / "truth" / f"run-{seed}"
    if logs.exists() or truth.exists():
        raise SystemExit(f"Run {seed} already exists. Runs are never overwritten; use a new seed.")
    env = {"SEED": str(seed), "SUBNET": f"10.77.{seed % 250}", "DURATION": str(duration)}
    compose = ["compose", "-p", f"nightshift-{seed}", "-f", "lab/compose.yaml"]
    try:
        with STARTING:
            docker(*compose, "up", "-d", env=env)
        docker("wait", f"nightshift-{seed}-staff-1", f"nightshift-{seed}-attacker-1")
        output = docker(*compose, "logs", "staff", "attacker", env=env)
        logs.mkdir(parents=True)
        truth.mkdir(parents=True)
        for part in ("ssh", "web", "files"):
            docker("cp", f"nightshift-{seed}-{part}-1:/logs/{part}", str(logs))
        for who in ("staff", "attacker"):
            docker("cp", f"nightshift-{seed}-{who}-1:/truth/{who}.jsonl", str(truth))
        (truth / "output.txt").write_text(output, encoding="utf-8")
        ok = "staff finished" in output and "attacker finished" in output
        return f"run {seed}: {'finished' if ok else 'FAILED, see ' + str(truth / 'output.txt')}"
    finally:
        docker(*compose, "down", "-v", "-t", "2", env=env, check=False)


def password():
    env = ROOT / ".env"
    if not env.exists():
        env.write_text(f"SPLUNK_PASSWORD=Lab-{secrets.token_hex(8)}-9Z\n")
    return env.read_text().strip().split("=", 1)[1]


def wait_until_healthy():
    for _ in range(150):
        if docker("inspect", "-f", "{{.State.Health.Status}}", SPLUNK, check=False) == "healthy":
            return
        time.sleep(4)
    raise SystemExit(f"Splunk did not start within 10 minutes. Try: docker logs {SPLUNK}")


def search(query, app="night_shift"):
    out = docker("exec", "-u", "splunk", SPLUNK, "/opt/splunk/bin/splunk", "search", query, "-app", app,
                 "-output", "csv", "-maxout", "0", "-earliest_time", "0", "-auth", f"admin:{password()}")
    return list(csv.DictReader(io.StringIO(out)))


def start_splunk():
    docker("compose", "-f", "splunk/compose.yaml", "up", "-d", env={"SPLUNK_PASSWORD": password()})
    wait_until_healthy()
    docker("cp", f"{DATA / 'logs'}{os.sep}.", f"{SPLUNK}:/lab-logs")
    docker("exec", "-u", "root", SPLUNK, "chmod", "-R", "a+rX", "/lab-logs")
    docker("exec", "-u", "root", SPLUNK, "rm", "-rf", APP)
    docker("cp", str(ROOT / "splunk" / "night_shift"), f"{SPLUNK}:{APP}")
    docker("exec", "-u", "root", SPLUNK, "chown", "-R", "splunk:splunk", APP)
    docker("restart", SPLUNK)
    time.sleep(10)
    wait_until_healthy()
    wait_for_logs()


def wait_for_logs():
    files = [p for p in (DATA / "logs").rglob("*") if p.is_file()]
    expected = sum(sum(1 for line in open(p, "rb") if line.strip()) for p in files)
    found = 0
    for _ in range(60):
        rows = search("index=nightshift | stats count")
        found = int(rows[0]["count"]) if rows else 0
        if found == expected:
            devices = search("| inputlookup nightshift_assets.csv | search device=* owner=* | stats count")
            if not devices or int(devices[0]["count"]) < 20:
                raise SystemExit("Splunk's copy of the device list is damaged, so the rules cannot work.")
            print(f"Splunk has all {found} log lines.")
            return
        time.sleep(4)
    raise SystemExit(f"Splunk has {found} of {expected} log lines.")


def write_csv(path, rows):
    path.parent.mkdir(exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def rules_fingerprint():
    h = hashlib.sha256()
    for p in sorted((ROOT / "splunk/night_shift").rglob("*")):
        if p.suffix in (".conf", ".csv"):
            h.update(p.read_bytes())
    return h.hexdigest()[:16]


def collect_alerts():
    alerts = []
    for rule in RULES:
        rows = search(f'| savedsearch "{rule}"')
        print(f"{rule}: {len(rows)} alerts")
        alerts += rows
    alerts.sort(key=lambda a: (a["run"], float(a["first"]), a["rule"]))
    seen = {}
    for i, a in enumerate(alerts):          # an id stays the same when more runs are added
        key = f"{a['run']}-{a['rule']}"
        seen[key] = seen.get(key, 0) + 1
        alerts[i] = {"alert_id": f"{key}-{seen[key]}", **a}
    write_csv(DATA / "alerts.csv", alerts)
    events = search("index=nightshift | sort 0 _time | eval time=_time | table time run sourcetype src user _raw")
    write_csv(DATA / "events.csv", events)
    print(f"{len(alerts)} alerts, {len(events)} events, rules {rules_fingerprint()}")


def fingerprints():
    from triage import PROMPT_ID
    return {"rules": rules_fingerprint(), "prompt": PROMPT_ID}


def python(*args):
    subprocess.run([sys.executable, *args], cwd=ROOT, check=True)


def final(seeds):
    frozen = json.loads((ROOT / "frozen.json").read_text())
    if {k: frozen[k] for k in ("rules", "prompt")} != fingerprints():
        raise SystemExit("The rules or the prompt changed after the freeze. These runs would not be a fair test.")
    if frozen["tuning_run"] in seeds:
        raise SystemExit("The tuning run cannot be used for scoring.")
    docker("stop", "-t", "90", SPLUNK, check=False)      # makes room: Docker has only 2 GB here
    run_all(seeds)
    start_splunk()
    collect_alerts()
    python("triage.py", *seeds)
    python("score.py", "final", *seeds)
    python("report.py", *seeds)
    docker("cp", str(DATA / "alerts_triaged.csv"), f"{SPLUNK}:{APP}/lookups/alerts_triaged.csv")
    docker("exec", "-u", "root", SPLUNK, "chown", "splunk:splunk", f"{APP}/lookups/alerts_triaged.csv")


def run_all(seeds):
    with ThreadPoolExecutor(len(seeds)) as pool:
        for line in pool.map(lambda s: run_company(int(s), int(os.environ.get("DURATION", 300))), seeds):
            print(line, flush=True)
            if "FAILED" in line:
                raise SystemExit(1)


if __name__ == "__main__":
    command, *rest = sys.argv[1:] or ["help"]
    if command == "build":
        print(docker("build", "-t", "nightshift-lab:1", "lab")[-300:])
    elif command == "run" and rest:
        run_all(rest)
    elif command == "splunk":
        start_splunk()
    elif command == "alerts":
        collect_alerts()
    elif command == "freeze" and rest:
        (ROOT / "frozen.json").write_text(json.dumps({"tuning_run": rest[0], **fingerprints()}, indent=2) + "\n")
        print((ROOT / "frozen.json").read_text())
    elif command == "final" and rest:
        final(rest)
    else:
        print(__doc__)
