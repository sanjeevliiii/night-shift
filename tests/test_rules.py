"""Runs the seven Splunk rules on the hand-made samples, in a test index of their own.

  python tests/test_rules.py          Splunk must be running (python lab.py splunk)

The test app is a copy of the rules with the index name changed. It is removed afterwards.
"""
import shutil
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))
import lab
import samples

TEST_APP = "/opt/splunk/etc/apps/night_shift_test"
INDEX = f"nightshift_test_{int(time.time())}"      # a new, empty index every time


def splunk(*args):
    return lab.docker("exec", "-u", "splunk", lab.SPLUNK, "/opt/splunk/bin/splunk", *args,
                      "-auth", f"admin:{lab.password()}")


def search(query):
    return lab.search(query, app="night_shift_test")


with tempfile.TemporaryDirectory() as tmp:
    app = Path(tmp) / "night_shift_test"
    (app / "default").mkdir(parents=True)
    for name in ("macros.conf", "savedsearches.conf"):
        text = (lab.ROOT / "splunk/night_shift/default" / name).read_text(encoding="utf-8")
        (app / "default" / name).write_text(text.replace("index=nightshift", f"index={INDEX}"),
                                            encoding="utf-8", newline="\n")
    shutil.copytree(lab.ROOT / "splunk/night_shift/lookups", app / "lookups")
    (app / "default" / "indexes.conf").write_text(
        f"[{INDEX}]\nhomePath = $SPLUNK_DB/{INDEX}/db\ncoldPath = $SPLUNK_DB/{INDEX}/colddb\n"
        f"thawedPath = $SPLUNK_DB/{INDEX}/thaweddb\n", newline="\n")
    logs = Path(tmp) / "samples"
    logs.mkdir()
    for kind, rows in samples.lines.items():
        (logs / kind).write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")
    lab.docker("cp", str(app), f"{lab.SPLUNK}:{TEST_APP}")
    lab.docker("cp", str(logs), f"{lab.SPLUNK}:/tmp/{INDEX}")
lab.docker("exec", "-u", "root", lab.SPLUNK, "chown", "-R", "splunk:splunk", TEST_APP, f"/tmp/{INDEX}")
try:
    lab.docker("restart", lab.SPLUNK)
    time.sleep(10)
    lab.wait_until_healthy()
    for kind, source in samples.SOURCES.items():
        splunk("add", "oneshot", f"/tmp/{INDEX}/{kind}", "-index", INDEX, "-sourcetype", f"ns:{kind}",
               "-rename-source", f"/lab-logs/run-{samples.RUN}/{source}")
    total = sum(map(len, samples.lines.values()))
    for _ in range(30):
        rows = search(f"index={INDEX} | stats count")
        if rows and int(rows[0]["count"]) == total:
            break
        time.sleep(2)
    else:
        raise SystemExit(f"The samples did not load: {rows} of {total}")

    found, failed = [], False
    for rule in lab.RULES:
        found += [(a["rule"], a["user"], a["src"]) for a in search(f'| savedsearch "{rule}"')]
    for rule in lab.RULES:
        short = rule.split()[0]
        want = {e for e in samples.EXPECTED if e[0] == short}
        got = sorted(f for f in found if f[0] == short)
        ok = got == sorted(want)
        failed |= not ok
        print(f"{'ok  ' if ok else 'FAIL'} {rule}" + ("" if ok else f"\n     wanted {sorted(want)}\n     got    {got}"))
finally:
    lab.docker("exec", "-u", "root", lab.SPLUNK, "rm", "-rf", TEST_APP, f"/tmp/{INDEX}")
    lab.docker("restart", lab.SPLUNK)          # so Splunk forgets the test app
    time.sleep(10)
    lab.wait_until_healthy()
sys.exit(failed)
