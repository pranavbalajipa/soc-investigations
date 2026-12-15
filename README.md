# SOC Investigations

Five security alerts I triaged end-to-end in authorised lab environments — documented the way I would hand them over on shift.

Each write-up records the signal, what I checked and in what order, what I ruled out, the decision, and the escalation note. All work was done in lab environments I own or with explicit written authorisation. No real company data, live IPs or usernames appear here; addresses use documentation ranges and usernames are synthetic.

## Investigations

| # | Alert | Status |
|---|-------|--------|
| 01 | Failed logins followed by a successful authentication | In progress |
| 02 | Phishing email triage — header analysis, SPF/DKIM/DMARC | Planned |
| 03 | Internal port scan — authorised or hostile? | Planned |
| 04 | Suspicious PowerShell execution — parent-child process tree | Planned |
| 05 | Suspected data exfiltration — volume baseline vs destination | Planned |

## How each write-up is structured

1. The signal
2. What I checked, in order
3. What I ruled out
4. Decision
5. Escalation note
6. What I'd do differently

## Tools

Splunk · Windows Event Viewer · LetsDefend
