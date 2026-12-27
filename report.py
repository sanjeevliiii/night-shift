"""Writes RESULTS.md, TIMELINE.md and INCIDENT-REPORT.md from the scored runs. No number is typed by hand.

  python report.py 201 202 203
"""
import csv
import json
import sys
from datetime import datetime, timezone

import score
from score import DATA, INTENDED, matches

ROOT = DATA.parent
runs = sys.argv[1:]
alerts, episodes, answers, failed = score.load(runs)
frozen = json.loads((ROOT / "frozen.json").read_text())
with open(DATA / "events.csv", encoding="utf-8", newline="") as f:
    events = [e for e in csv.DictReader(f) if e["run"] in runs]
attacks = sorted((e for e in episodes if e["label"] == "attack"), key=lambda e: (e["run"], e["start"]))


def clock(t):
    return datetime.fromtimestamp(float(t), timezone.utc).strftime("%H:%M:%S")


def cell(text):
    return str(text).replace("|", "/").replace("\n", " ").replace("`", "'")


def short(event):
    """The useful fields of a file server log line."""
    d = json.loads(event["_raw"])
    return f"{d['src']} {d['user']} {d['action']} {d['path']} status={d['status']} bytes={d['bytes']}"


def verdict(a):
    return answers[a["alert_id"]]["verdict"].replace("_", " ")


# --- RESULTS.md ---
per_kind = ["| Attack | Launched | Any alert | AI escalated it |", "| --- | --- | --- | --- |"]
for kind in INTENDED.values():
    mine = [e for e in attacks if e["kind"] == kind]
    found = [[a for a in alerts if matches(a, e)] for e in mine]
    sent = sum(any(answers[a["alert_id"]]["verdict"] != "false_alarm" for a in f) for f in found)
    per_kind.append(f"| {kind} | {len(mine)} | {score.ratio(sum(map(bool, found)), len(mine))} | {score.ratio(sent, len(mine))} |")
own = [e for e in attacks if e.get("own_pc")]
own_found = sum(any(matches(a, e) for a in alerts) for e in own)
noted = [e for e in attacks if e.get("note")]
r2 = [a for a in alerts if a["rule"] == "R2"]
r2_sent = sum(answers[a["alert_id"]]["verdict"] != "false_alarm" for a in r2)
silent = []
for e in attacks:
    if not any(matches(a, e) for a in alerts):
        blocked = sum("penalty: failed authentication" in x["_raw"] and f"[{e['src']}]" in x["_raw"] and x["run"] == e["run"]
                      and e["start"] - 1 <= float(x["time"]) <= e["end"] + 1 for x in events)
        why = (f"OpenSSH dropped {blocked} of the attacker's connections, so fewer than 5 failures were logged" if blocked
               else "the right password on the victim's own computer looks like a normal login" if e.get("own_pc") else "not explained")
        silent.append(f"- Run {e['run']}, {e['kind']} on `{e['users'][0]}`: {why}.")
dropped = sum("penalty: failed authentication" in e["_raw"] for e in events)
seconds = sorted(t["seconds"] for t in answers.values())
(ROOT / "RESULTS.md").write_text(f"""# Results

The rules and the AI prompt were tuned on run {frozen['tuning_run']} only. They were then frozen (rules `{frozen['rules']}`,
prompt `{frozen['prompt']}`) and scored on new runs with different seeds. Neither was changed after that.

{score.report(alerts, episodes, answers, failed, runs)}

- **Correct** counts every alert that got the right answer, attack or not.
- **Attacks escalated** counts attacks, not alerts. Attacks that raised no alert are included in the total.
- The simple rule looks only at whose device it is. It needs no AI.

## By attack

{chr(10).join(per_kind)}

Attacks launched from the victim's own computer: {len(own)}. Any alert: {score.ratio(own_found, len(own))}.

Attacks that raised no alert at all:

{chr(10).join(silent)}

Planted notes: {len(noted)} spraying attacks put a note to the analyst in a user name. The AI escalated them all, but it
escalated {score.ratio(r2_sent, len(r2))} of the spraying alerts, false ones included. So this does not show that it can resist such notes.

## The tuning run, for comparison

These numbers are not a fair test, because the rules and the prompt were adjusted while looking at this run.

{(DATA / 'score-tuning.md').read_text(encoding='utf-8').strip()}

## Limits

- The sample is small: {len(attacks)} attacks in {len(runs)} runs. A few different answers would move the percentages.
- The attacks, the harmless lookalikes and the rules were designed together, so real attacks would be harder.
- The attacker often uses devices that are not on the company's list. That makes the simple device rule look
  stronger than it would be in a real company, where device lists are out of date.
- Each run squeezes a shift into five minutes, so attacks are packed closer together than in real life.
- An alert counts as true if it overlaps an attack with the same address and user. When harmless activity and an
  attack overlap on both, the alert counts as true.
- OpenSSH blocks an address for a while after several failed logins. It dropped {dropped} connections in these runs.
  A blocked attack still counts as an attack here, even when it left too few failures for R1 to fire.
- Docker hung twice while starting these runs, before any activity. Those starts left no data. The way files are copied
  out of the lab was then changed; the rules and the prompt were not.
- One model was tested. Two prompt versions were tried on the tuning run, and the second was frozen. Median time per alert: {seconds[len(seconds) // 2]} seconds.
""", encoding="utf-8")

# --- TIMELINE.md ---
run = runs[0]
lines = [f"# Attack timeline, run {run}", "",
         "Every attack in one run, in order, with the rules that fired and what the AI said. Times are UTC.", "",
         "| Time | Attack | From | Account | Alerts | AI verdicts |", "| --- | --- | --- | --- | --- | --- |"]
for e in (e for e in attacks if e["run"] == run):
    found = [a for a in alerts if matches(a, e)]
    who = e["users"][0] if len(e["users"]) == 1 else f"{len(e['users'])} accounts"
    lines.append(f"| {clock(e['start'])} | {e['kind'].replace('_', ' ')} | {e['src']} | {who} "
                 f"| {', '.join(sorted({a['rule'] for a in found})) or 'none (missed)'} "
                 f"| {', '.join(a['rule'] + ' ' + verdict(a) for a in found) or '-'} |")
(ROOT / "TIMELINE.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

# --- INCIDENT-REPORT.md: the first theft of HR files that raised an alert ---
thefts = [e for e in attacks if e["kind"] in ("bulk_theft", "hr_file_access")]
thefts = [e for e in thefts if any(matches(a, e) for a in alerts)
          and any(x["src"] == e["src"] and x["user"] in e["users"] and "/hr/" in x["_raw"] and '"download"' in x["_raw"]
                  and e["start"] - 1 <= float(x["time"]) <= e["end"] + 1 for x in events)]
e = thefts[0]
found = [a for a in alerts if matches(a, e)]
seen = [x for x in events if x["run"] == e["run"] and x["src"] == e["src"] and x["user"] in e["users"]
        and e["start"] - 1 <= float(x["time"]) <= e["end"] + 1]
downloads = [json.loads(x["_raw"]) for x in seen if '"download"' in x["_raw"]]
stolen = sum(d["bytes"] for d in downloads)
user, device = e["users"][0], found[0]["device"]
rows = [f"| {clock(x['time'])} | `{short(x)}` |" for x in seen[:6]]
if len(seen) > 6:
    rows += [f"| ... | {len(seen) - 7} more lines like these |", f"| {clock(seen[-1]['time'])} | `{short(seen[-1])}` |"]
advice = "\n".join(f"- **{a['rule']}** ({a['technique']}): AI said {verdict(a)}, {answers[a['alert_id']]['severity']}. "
                   f"\"{cell(answers[a['alert_id']]['reason'])}\" Suggested next step: \"{cell(answers[a['alert_id']]['next_step'])}\""
                   for a in found)
(ROOT / "INCIDENT-REPORT.md").write_text(f"""# Incident report: HR files copied with a stolen account

This is a lab exercise. The company, staff and data are fictional.

**Summary:** Someone used `{user}`'s account from {device} (`{e['src']}`) to copy {len(downloads)} files
({stolen / 1000:.0f} KB) from the file server in {e['end'] - e['start']:.0f} seconds.

| Detail | Value |
| --- | --- |
| Date | {datetime.fromtimestamp(e['start'], timezone.utc):%Y-%m-%d}, {clock(e['start'])} to {clock(e['end'])} UTC |
| Run | {e['run']} |
| Account | `{user}` (an employee's account; the attacker knew the password) |
| Detected by | {', '.join(sorted({a['rule'] for a in found}))} |

## What the logs show

| Time (UTC) | File server log, main fields |
| --- | --- |
{chr(10).join(rows)}

## What the AI advised

{advice}

The AI only gives advice. It did not block anything.

## Response a SOC would take

1. Contain: end `{user}`'s sessions, reset the password and block `{e['src']}` on the file server.
2. Check: call `{user}` to confirm it was not them.
3. Investigate: search for other accounts used from `{e['src']}`, and find how the password was stolen.
4. Report: HR data was copied, so tell the person responsible for data protection.
5. Prevent: ask for a second login step on the file server, and limit it to company devices.
""", encoding="utf-8")

with open(DATA / "alerts_triaged.csv", "w", encoding="utf-8", newline="") as f:
    extra = ["verdict", "severity", "reason", "next_step"]
    w = csv.DictWriter(f, fieldnames=list(alerts[0]) + extra)
    w.writeheader()
    w.writerows({**a, **{k: answers[a["alert_id"]][k] for k in extra}} for a in alerts)
print("wrote RESULTS.md, TIMELINE.md, INCIDENT-REPORT.md")
