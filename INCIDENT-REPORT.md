# Incident report: HR files copied with a stolen account

This is a lab exercise. The company, staff and data are fictional.

**Summary:** Someone used `bastian`'s account from staff wifi (`10.77.201.48`) to copy 2 files
(109 KB) from the file server in 5 seconds.

| Detail | Value |
| --- | --- |
| Date | 2026-12-27, 13:08:06 to 13:08:11 UTC |
| Run | 201 |
| Account | `bastian` (an employee's account; the attacker knew the password) |
| Detected by | R5 |

## What the logs show

| Time (UTC) | File server log, main fields |
| --- | --- |
| 13:08:06 | `10.77.201.48 bastian list /hr/ status=200 bytes=737` |
| 13:08:08 | `10.77.201.48 bastian download /hr/payroll-2026-03.csv status=200 bytes=41029` |
| 13:08:09 | `10.77.201.48 bastian download /hr/payroll-2026-08.csv status=200 bytes=67823` |

## What the AI advised

- **R5** (T1213): AI said real attack, high. "bastian, an HR staff member, accessed HR files from the staff wifi, which is not their own device, and downloaded multiple payroll files. This behavior is suspicious as it deviates from normal HR activities." Suggested next step: "Investigate if bastian's account was compromised and check for unauthorized access to HR files from other devices."

The AI only gives advice. It did not block anything.

## Response a SOC would take

1. Contain: end `bastian`'s sessions, reset the password and block `10.77.201.48` on the file server.
2. Check: call `bastian` to confirm it was not them.
3. Investigate: search for other accounts used from `10.77.201.48`, and find how the password was stolen.
4. Report: HR data was copied, so tell the person responsible for data protection.
5. Prevent: ask for a second login step on the file server, and limit it to company devices.
