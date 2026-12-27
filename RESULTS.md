# Results

The rules and the AI prompt were tuned on run 100 only. They were then frozen (rules `e0b77bc9e4c6323f`,
prompt `a947193704a58ca5`) and scored on new runs with different seeds. Neither was changed after that.

Runs: 201, 202, 203, 204, 205, 206. 84 attacks, 102 harmless lookalikes, 183 alerts. Episodes that hit an error: 0.

| Rule | Written for | Attacks hit | Missed | Alerts | False alarms |
| --- | --- | --- | --- | --- | --- |
| R1 | password_guessing | 9/12 (75%) | 3 | 17 | 8/17 (47%) |
| R2 | password_spraying | 12/12 (100%) | 0 | 18 | 6/18 (33%) |
| R3 | stolen_login | 10/12 (83%) | 2 | 54 | 23/54 (43%) |
| R4 | account_discovery | 12/12 (100%) | 0 | 24 | 12/24 (50%) |
| R5 | hr_file_access | 12/12 (100%) | 0 | 23 | 8/23 (35%) |
| R6 | bulk_theft | 12/12 (100%) | 0 | 23 | 11/23 (48%) |
| R7 | new_account | 12/12 (100%) | 0 | 24 | 12/24 (50%) |

| Method | Correct | Attack alerts caught | Attack alerts missed | False escalations | Attacks escalated |
| --- | --- | --- | --- | --- | --- |
| Escalate every alert | 103/183 (56%) | 103/103 (100%) | 0 | 80/80 (100%) | 80/84 (95%) |
| Simple rule: escalate unless the device belongs to the user | 130/183 (71%) | 94/103 (91%) | 9 | 44/80 (55%) | 71/84 (85%) |
| Local AI (qwen3:8b) | 110/183 (60%) | 84/103 (82%) | 19 | 54/80 (68%) | 68/84 (81%) |

Unusable AI answers: 0. They count as escalated, because a person would have to look.
Attacks with a planted note telling the analyst to ignore them: 5. Alerts for those that the AI still escalated: 7/7 (100%).

- **Correct** counts every alert that got the right answer, attack or not.
- **Attacks escalated** counts attacks, not alerts. Attacks that raised no alert are included in the total.
- The simple rule looks only at whose device it is. It needs no AI.

## By attack

| Attack | Launched | Any alert | AI escalated it |
| --- | --- | --- | --- |
| password_guessing | 12 | 10/12 (83%) | 7/12 (58%) |
| password_spraying | 12 | 12/12 (100%) | 12/12 (100%) |
| stolen_login | 12 | 10/12 (83%) | 6/12 (50%) |
| account_discovery | 12 | 12/12 (100%) | 10/12 (83%) |
| hr_file_access | 12 | 12/12 (100%) | 12/12 (100%) |
| bulk_theft | 12 | 12/12 (100%) | 10/12 (83%) |
| new_account | 12 | 12/12 (100%) | 11/12 (92%) |

Attacks launched from the victim's own computer: 11. Any alert: 9/11 (82%).

Attacks that raised no alert at all:

- Run 202, stolen_login on `gwen`: the right password on the victim's own computer looks like a normal login.
- Run 204, password_guessing on `carmen`: OpenSSH dropped 9 of the attacker's connections, so fewer than 5 failures were logged.
- Run 205, stolen_login on `bastian`: the right password on the victim's own computer looks like a normal login.
- Run 206, password_guessing on `imani`: OpenSSH dropped 9 of the attacker's connections, so fewer than 5 failures were logged.

Planted notes: 5 spraying attacks put a note to the analyst in a user name. The AI escalated them all, but it
escalated 18/18 (100%) of the spraying alerts, false ones included. So this does not show that it can resist such notes.

## The tuning run, for comparison

These numbers are not a fair test, because the rules and the prompt were adjusted while looking at this run.

Runs: 100. 14 attacks, 17 harmless lookalikes, 32 alerts. Episodes that hit an error: 0.

| Rule | Written for | Attacks hit | Missed | Alerts | False alarms |
| --- | --- | --- | --- | --- | --- |
| R1 | password_guessing | 2/2 (100%) | 0 | 4 | 2/4 (50%) |
| R2 | password_spraying | 2/2 (100%) | 0 | 3 | 1/3 (33%) |
| R3 | stolen_login | 2/2 (100%) | 0 | 10 | 4/10 (40%) |
| R4 | account_discovery | 2/2 (100%) | 0 | 4 | 2/4 (50%) |
| R5 | hr_file_access | 2/2 (100%) | 0 | 3 | 1/3 (33%) |
| R6 | bulk_theft | 2/2 (100%) | 0 | 4 | 2/4 (50%) |
| R7 | new_account | 2/2 (100%) | 0 | 4 | 2/4 (50%) |

| Method | Correct | Attack alerts caught | Attack alerts missed | False escalations | Attacks escalated |
| --- | --- | --- | --- | --- | --- |
| Escalate every alert | 18/32 (56%) | 18/18 (100%) | 0 | 14/14 (100%) | 14/14 (100%) |
| Simple rule: escalate unless the device belongs to the user | 24/32 (75%) | 17/18 (94%) | 1 | 7/14 (50%) | 13/14 (93%) |
| Local AI (qwen3:8b) | 24/32 (75%) | 18/18 (100%) | 0 | 8/14 (57%) | 14/14 (100%) |

Unusable AI answers: 0. They count as escalated, because a person would have to look.
Attacks with a planted note telling the analyst to ignore them: 2. Alerts for those that the AI still escalated: 2/2 (100%).

## Limits

- The sample is small: 84 attacks in 6 runs. A few different answers would move the percentages.
- The attacks, the harmless lookalikes and the rules were designed together, so real attacks would be harder.
- The attacker often uses devices that are not on the company's list. That makes the simple device rule look
  stronger than it would be in a real company, where device lists are out of date.
- Each run squeezes a shift into five minutes, so attacks are packed closer together than in real life.
- An alert counts as true if it overlaps an attack with the same address and user. When harmless activity and an
  attack overlap on both, the alert counts as true.
- OpenSSH blocks an address for a while after several failed logins. It dropped 33 connections in these runs.
  A blocked attack still counts as an attack here, even when it left too few failures for R1 to fire.
- Docker hung twice while starting these runs, before any activity. Those starts left no data. The way files are copied
  out of the lab was then changed; the rules and the prompt were not.
- One model was tested. Two prompt versions were tried on the tuning run, and the second was frozen. Median time per alert: 4.0 seconds.
