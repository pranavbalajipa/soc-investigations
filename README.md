# SOC Investigations

Public notes from my SOC practice. Each write-up takes one alert from a practice lab and covers:

- what triggered it
- what I checked, and in what order
- what I ruled out and why
- my decision (benign, needs more data, or escalate)
- the handover note I would send to L2

All work is done in practice labs I own or am authorised to use. No real company data, live IPs or real usernames are included. Addresses use documentation ranges and usernames are made up.

## Write-ups

| # | Alert | Status |
|---|-------|--------|
| 01 | Phishing email — external sender, suspicious URL | [Done](writeups/01-phishing-email-triage.md) |
| 02 | Phishing URL allowed — host contained | [Done](writeups/02-phishing-url-triage.md) |
| 03 | Phishing email with password-protected ZIP — blocked before delivery | [Done](writeups/03-phishing-attachment-triage.md) |
| 04 | Failed RDP logins, then a successful login — CVE-2024-49138 exploit | [Done](writeups/04-failed-logins-successful-login.md) |
| 05 | Internal port scan — authorised scanner or not? | Planned |
| 06 | Word spawns PowerShell — process tree | Planned |
| 07 | Large outbound transfer at night — backup or exfil? | Planned |

Only write-ups marked **Done** are finished notes. The rest are queued practice.

## How each write-up is structured

1. The signal — what triggered the alert
2. What I checked, in order
3. What I ruled out
4. Decision — one line of reasoning
5. Handover note — what I would send to L2 if I escalate
6. What I would do differently

The template is in [TEMPLATE.md](TEMPLATE.md). Finished write-ups go in `writeups/`.

## Tools

Splunk · Windows Event Viewer · LetsDefend · VirusTotal
