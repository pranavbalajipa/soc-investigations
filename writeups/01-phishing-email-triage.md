# Alert 01 — Phishing email: external sender, suspicious link

**Source:** LetsDefend SOC practice alert — SOC101 Phishing Mail Detected (Event ID 87)
**Alert time:** 2021-04-04 23:00:15 +03:00 · **Reviewed:** 2026-12-20
**Affected asset:** `user01@example.com` (recipient)

> Addresses and IPs below are changed to example values. Everything else is from the alert as I saw it.

## 1. The signal

A phishing alert (SOC101) fired for an email delivered to `user01@example.com`:

- **Sender:** `sender@example.net` (external email address)
- **Subject:** "Its a Must have for your Phone"
- **Source SMTP IP:** `203.0.113.45`
- **Device action at alert time:** Allowed — the message was delivered, not blocked
- **Severity / type:** Medium / Exchange

## 2. What I checked, in order

1. Read the alert details — sender, recipient, subject, source SMTP IP and device action (Allowed).
2. Checked the source IP on VirusTotal: **1 of 92** vendors flagged it as malicious.
3. Opened Email Security, took the URL from the email and checked it on VirusTotal: it came back **suspicious**.
4. Searched Log Management by date, event ID, sender and IP to see whether the recipient opened the mail or clicked the link. Every search came back empty, so this could not be confirmed.

## 3. What I ruled out

- **A legitimate internal notification** — did not fit: the mail came from an external email address via an external SMTP server, not from an internal system.
- **What I could not rule out:** whether the user clicked the link. Log Management returned no results for the window and indicators I searched.

## 4. Decision

**True positive — closed at L1 (not escalated).** The source IP was flagged on VirusTotal and the URL in the email was suspicious, so I treated the email as malicious.

Action taken: deleted the email in Email Security (status confirmed as Deleted), noted the limitation below, and closed the alert. No L2 escalation ticket was raised: containment was done and there was no evidence the link was clicked.

## 5. If it had needed escalation (it did not — closed at L1)

Facts I would have handed to L2:

- **Alert:** SOC101 Phishing Mail Detected, Event ID 87, 2021-04-04 23:00:15 +03:00.
- **Message:** one email to `user01@example.com` from `sender@example.net`, subject "Its a Must have for your Phone", source SMTP IP `203.0.113.45`. Device action at alert time: Allowed.
- **Reputation:** IP — 1/92 malicious on VirusTotal; URL in the email — suspicious on VirusTotal.
- **Action taken:** email deleted in Email Security; alert closed as true positive.
- **Unknown:** whether the user opened or clicked the link (no Log Management results). Recommend checking endpoint/web logs for any connection to the URL if they become available.

## 6. What I'd do differently

With web proxy or DNS logs available, I would check whether the recipient actually reached the link before closing. I would also search for other recipients of the same sender or URL to see whether the message went to more than one mailbox.
