# SOC Investigations

Notes from security alerts I worked through in my own lab — what triggered, what I checked, what I ruled out, and what I'd do next on a real shift.

All of this is from lab environments I own or had written permission to use. No real company data, live IPs or real usernames are here; addresses use documentation ranges and usernames are made up.

## Investigations

| # | Alert | Status |
|---|-------|--------|
| 01 | Failed logins then a successful login | In progress |
| 02 | Phishing email — header checks, SPF/DKIM/DMARC | Planned |
| 03 | Internal port scan — authorised scanner or not? | Planned |
| 04 | Word spawns PowerShell — process tree | Planned |
| 05 | Large outbound transfer at night — backup or exfil? | Planned |

## Format for each

- What the alert was
- What I checked, and in what order
- What I ruled out and why
- Decision: close, need more data, or escalate
- The note I'd hand to L2
- What I'd do differently

## Tools

Splunk · Windows Event Viewer · LetsDefend
