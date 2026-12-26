# Alert 01 — Phishing email: external sender, suspicious link

**Source:** LetsDefend SOC practice alert — SOC101 Phishing Mail Detected (Event ID 87)
**Alert time:** 2021-04-04 23:00:15 +03:00 · **Reviewed:** 2026-12-20
**Affected asset:** `user01@example.com` (recipient)
**Result:** True positive · closed at L1

> Addresses and IPs below are changed to example values. Everything else is from the alert as I saw it.

**Short version:** A phishing alert fired on an email that had already been delivered. I checked the sender IP and the link on VirusTotal, searched the logs for any click but couldn't confirm one, deleted the mail and closed it at L1.

**Tools I used:** LetsDefend (Email Security, Log Management), VirusTotal.

## 1. The signal

A phishing alert (SOC101) fired for an email delivered to `user01@example.com`:

- **Sender:** `sender@example.net` (external email address)
- **Subject:** "Its a Must have for your Phone"
- **Source SMTP IP:** `203.0.113.45`
- **Device action at alert time:** Allowed — the message was delivered, not blocked
- **Severity / type:** Medium / Exchange

Two things stood out to me: the sender was external, and the subject was vague and trying to sound urgent.

## 2. What I checked, in order

1. Read the alert details — sender, recipient, subject, source SMTP IP and device action. The action was **Allowed**, so the email had gone to the mailbox.
2. Checked the source IP on **VirusTotal**: 1 of 92 vendors flagged it as malicious. I noted it, but 1/92 is weak on its own.
3. Opened **Email Security**, opened the email, took the URL inside it and checked that on VirusTotal: it came back **suspicious**.
4. Searched **Log Management** by date, event ID, sender and IP to see if the user opened the mail or clicked the link. Every search came back empty.

## 3. What I ruled out

- **A legitimate internal notification** — no. It came from an external email address through an external SMTP server.
- **Click / open confirmed** — no. Log Management returned nothing for the window I searched.

What I couldn't rule out: whether the user clicked the link. I only know my searches found nothing, not that nothing happened.

## 4. Decision

**True positive — closed at L1 (not escalated).**

The IP had a hit on VirusTotal and the URL in the email was suspicious, so I treated the mail as malicious. I deleted it in Email Security (the status showed Deleted). I didn't raise an L2 ticket because the mail was removed and there was no evidence of a click.

**What I'd tell the user:** "We removed a suspicious email from your mailbox. Please don't open it or click any links in it. If you already clicked a link or entered any details, tell the SOC right away."

## 5. If it had needed escalation (it did not — closed at L1)

Facts I would have handed to L2:

- **Alert:** SOC101 Phishing Mail Detected, Event ID 87, 2021-04-04 23:00:15 +03:00.
- **Message:** one email to `user01@example.com` from `sender@example.net`, subject "Its a Must have for your Phone", source SMTP IP `203.0.113.45`. Device action at alert time: Allowed.
- **Reputation:** IP — 1/92 malicious on VirusTotal; URL in the email — suspicious on VirusTotal.
- **Action taken:** email deleted in Email Security; alert closed as true positive.
- **Unknown:** whether the user opened or clicked the link (no Log Management results). Recommend checking endpoint/web logs for any connection to the URL if they become available.

## 6. What I'd do differently

With web proxy or DNS logs available, I would check whether the recipient actually reached the link before closing. I would also search for other recipients of the same sender or URL to see if the message went to more than one mailbox.

**What still confused me:** I couldn't prove the user didn't click — I just had no log hits. I closed at L1 because that's what the playbook said for this case. If a senior had said "escalate anyway because click status is unknown", I'd understand that too.
