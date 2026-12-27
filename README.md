# Night Shift

A small security operations centre (SOC) lab. A made-up company runs in Docker, an attacker breaks in,
Splunk raises alerts, and a local AI model reads each alert and advises whether it is real.

**In short:** the rules noticed 80 of 84 attacks, but 80 of their 183 alerts were false alarms. The AI judged 110 of 183 alerts correctly (60%) and dismissed 19 alerts that were real attacks. A one-line check of whose device it was did better (130 of 183, 71%). In this lab, the AI was not good enough to decide which alerts a person can skip.

See [RESULTS.md](RESULTS.md) for every number, [INCIDENT-REPORT.md](INCIDENT-REPORT.md) for one theft
step by step, [TIMELINE.md](TIMELINE.md) for all the attacks in one run, and
[DETECTIONS.md](DETECTIONS.md) for the rules and what they cannot see.

Everything runs on one laptop. The company, staff, passwords and HR files are fictional.

## How it works

```mermaid
flowchart LR
  subgraph lab[Closed lab network, no internet]
    ST[Staff traffic<br/>normal work and honest mistakes] --> SV[SSH server<br/>web portal<br/>file server]
    AT[Attacker<br/>7 kinds of attack] --> SV
  end
  SV -->|real logs| SP[Splunk<br/>7 rules]
  SP -->|alert and nearby log lines| AI[Local AI triage<br/>qwen3:8b, advice only]
  AI --> SC[Scoring]
  ST -.->|what really happened| KEY[(Answer key)]
  AT -.-> KEY
  KEY -.-> SC
```

- The logs come from real activity: real OpenSSH logins, real `sudo` and `useradd`, real file downloads.
- Attacks are mixed with harmless events that look the same, such as mistyped passwords, a
  backup job, and an admin adding a new starter.
- The AI gets the alert and up to 40 nearby log lines. It never sees the answer key, and it cannot take any action.
- The rules and the prompt were tuned on one run, frozen, and then scored on six new runs.

## What I found

| Method | Alerts judged correctly | Real attack alerts missed | False alarms sent to a person |
| --- | --- | --- | --- |
| Send every alert to a person | 103/183 (56%) | 0/103 | 80/80 (100%) |
| Simple rule: is it the user's own device? | 130/183 (71%) | 9/103 (9%) | 44/80 (55%) |
| Local AI (`qwen3:8b`) | 110/183 (60%) | 19/103 (18%) | 54/80 (68%) |

- **The practice score was misleading.** On the run used for tuning, the AI missed nothing and got 75% right.
  On six new runs it fell to 60%. That is why the scoring runs were kept separate.
- **The AI struggled with stolen accounts.** A login from staff wifi looks the same whether it is the
  employee or a thief. It escalated only 6 of 12 stolen logins.
- **It treated every new account as an attack.** It escalated all 12 of the normal ones, so for that rule it saved no work.
- **A defence hid two attacks.** OpenSSH blocked two password guessers after a few tries. Too few failures were
  logged for the rule to fire, and no rule was watching for the block itself.
- **Next step:** give the AI facts it lacks, such as approved change tickets and each person's usual
  habits, and add a rule for blocked connections. Then score again on new runs.

![Splunk dashboard](screenshots/splunk-dashboard.png)

## Safety

- The lab network has no route to the internet, and no lab service is opened on the host.
  `tests/check_isolation.py` checks both during a run.
- The attack scripts refuse any target that is not one of the lab's own three servers.
- Log text is treated as untrusted. Some attacks plant a note in a user name, telling the analyst to ignore them.
- Splunk is only reachable from the same computer, at `127.0.0.1:8010`.

Only attack systems you own or have permission to test.

## Run it

You need Python 3.12, [Ollama](https://ollama.com) and Docker Desktop. The first start of Splunk
downloads several GB. No Python packages are needed.

```
ollama pull qwen3:8b
python tests/test_scoring.py
python lab.py build
python lab.py final 301 302 303
```

`final` runs one company per seed, loads the logs into Splunk, runs the rules, asks the AI, scores the
answers and writes the reports. Choose seeds that have not been used before.
The dashboard is at <http://localhost:8010/en-US/app/night_shift/night_shift>. The user name is
`admin`, and the password is in the `.env` file that `lab.py` creates.

To change the rules or the prompt, tune on a run of their own first:

```
python lab.py run 300
python lab.py splunk
python lab.py alerts
python triage.py 300
python score.py tuning 300
python lab.py freeze 300
```

More tests: `python tests/test_rules.py` checks each rule against hand-made sample lines in a separate
index, and `python tests/test_ai.py` does the same for the AI. Samples are never counted in the results.

## Limits

- This is not live monitoring. Docker had only 2 GB of memory here, so the lab runs first, and Splunk
  starts afterwards and loads the saved logs.
- The sample is small, and the attacks, lookalikes and rules were designed together. Expect lower
  scores against attacks someone else wrote.
- The attacker often uses devices that are not on the company's list, which makes them easier to spot than in real life.
- One AI model and one prompt were scored. Two prompt versions were tried on the tuning run.

## Versions

| Part | Version |
| --- | --- |
| Base image | `python:3.12-slim`, pinned by digest in [lab/Dockerfile](lab/Dockerfile) (Debian 13) |
| openssh-server, openssh-client | 1:10.0p1-7+deb13u4 |
| sudo | 1.9.16p2-3+deb13u9 |
| iproute2 | 6.15.0-1 |
| Splunk Enterprise | 10.9.0.3 |
| AI model | `qwen3:8b` in Ollama 0.40.26 |
