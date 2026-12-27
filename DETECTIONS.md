# Detections and known gaps

Each rule is a Splunk saved search in
[savedsearches.conf](splunk/night_shift/default/savedsearches.conf). The technique IDs were checked on
[attack.mitre.org](https://attack.mitre.org) on 27 December 2026.

| Rule | Fires when | MITRE ATT&CK | Known gaps |
| --- | --- | --- | --- |
| R1 Password guessing | One address fails 5 or more times on one account | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | Fewer tries, or more than a minute between tries. OpenSSH may block the address before the fifth failure, and no rule reads its `drop connection` lines. This hid two attacks in the scored runs. A forgetful employee can set it off. |
| R2 Password spraying | One address fails on 4 or more accounts | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Spraying 3 accounts, or from many addresses. A busy shared computer can set it off. |
| R3 Login from another device | An account logs in from a device that is not its own | [T1078](https://attack.mitre.org/techniques/T1078/) | Cannot see a stolen account used on the victim's own computer or the shared kiosk. Every wifi login sets it off. |
| R4 Account discovery | One user runs 2 or more account-listing commands | [T1087.001](https://attack.mitre.org/techniques/T1087/001/) | A single command, or the same information read another way. Admins set it off. |
| R5 Unusual HR file access | A non-HR account opens the HR folder, or an HR account does so from another device | [T1213](https://attack.mitre.org/techniques/T1213/) | An HR account used on its own computer. |
| R6 Bulk download | One account downloads 15 or more files without a 30-second pause | [T1039](https://attack.mitre.org/techniques/T1039/) | Slow theft, a few very large files, or theft with the backup account from the backup server. Large project downloads set it off. |
| R7 New account | A local account is created | [T1136.001](https://attack.mitre.org/techniques/T1136/001/) | An account added by editing files directly. Every normal new starter sets it off. |

## Not covered at all

- Malware, phishing, and anything that happens on the workstations themselves: the lab has no endpoint logs.
- Commands typed inside an interactive SSH shell. The server logs the command each session starts with.
- Deleting or changing the logs.
- Theft to a real outside address. The lab has no internet route, so data only moves inside the lab network.
