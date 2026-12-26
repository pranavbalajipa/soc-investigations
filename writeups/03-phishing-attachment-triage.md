# Alert 03 — Phishing email with a password-protected ZIP, blocked before delivery

**Source:** LetsDefend SOC practice alert — SOC140 Phishing Mail Detected — Suspicious Task Scheduler (Event ID 82)
**Alert time:** 2021-03-21 12:26:57 +03:00 · **Reviewed:** 2026-12-20
**Affected asset:** `user03@example.com` (recipient)
**Result:** True positive · Playbook score 15/15 · closed at L1 (no escalation)

> Recipient, sender and SMTP IP are changed to example values. Malicious indicators are defanged. Everything else is from the alert as I saw it.

**Short version:** An email with a "COVID19 Vaccine" subject and a password-protected ZIP arrived at the mail gateway — and the gateway **blocked** it before it reached the mailbox. The attachment was flagged malicious anyway, so the alert is still a true positive. No containment needed, closed at L1.

**Tools I used:** LetsDefend (Email Security, Log Management), VirusTotal, Hybrid Analysis (ANY.RUN).

## 1. The signal

An Exchange alert (SOC140, Medium) fired for a suspicious email:

- **From:** `sender@example.org` (external)
- **To:** `user03@example.com`
- **Subject:** "COVID19 Vaccine"
- **Source SMTP IP:** `203.0.113.60`
- **Device action:** **Blocked** — the message was not delivered
- **Body:** "Hey, did you read breaking news about Covid-19. Open it now!" plus `password: infected`
- **Attachment:** password-protected ZIP `72c812cf21909a48eb9cceb9e04b865d` containing `Material.pdf`
- **Type / severity:** Exchange / Medium

Two things I noticed: the sender was external, and the ZIP password was written right in the email. Attackers do that so scanners can't peek inside the archive.

## 2. What I checked, in order

1. Read the alert details — sender, recipient, subject, source SMTP IP and device action (Blocked).
2. Opened **Email Security** and filtered by the sender address. Found the email dated 2021-03-21 14:56:57 with subject "COVID19 Vaccine". Opened it: body text, the ZIP password (`infected`) and one attachment.
3. Looked up the attachment hashes on **VirusTotal** and **Hybrid Analysis**:
   - ZIP MD5: `957774f297ae3c13d233bb0ba2dfc352`
   - `Material.pdf` MD5: `72c812cf21909a48eb9cceb9e04b865d`
   - `Material.pdf` SHA256: `39fb927c32221134a423760c5d1f58bca4cbbcc87c891c79e390a22b63608eb4`
   Both were flagged malicious. A sandbox run (ANY.RUN) showed malicious activity and a callback attempt to `a[.]pomf[.]cat` → `69.39.225.3` (C2, defanged).
4. Searched **Log Management** by source address `203.0.113.60`: one Exchange event at 2021-03-21 14:36:51 from `203.0.113.60:49371` to internal mail server `192.0.2.20:25`, with matching sender and recipient. The mail reached the gateway, and the alert's Device Action **Blocked** means it didn't reach the user's mailbox.
5. No endpoint containment was needed because the message wasn't delivered. There's no endpoint evidence for this alert.

## 3. What I ruled out

- **A harmless vaccine notification** — no: unknown external sender, urgent generic wording, a password-protected archive and a PDF that sandbox/VirusTotal flagged as malicious.
- **The user opened the attachment** — no: the email was blocked before delivery and no log evidence shows a click or file open.
- **"Blocked means false positive"** — no: the email was genuinely malicious; blocking is the security control doing its job. The alert is still a true positive.

## 4. Decision

**True positive — closed at L1 (no escalation).**

The attachment was confirmed malicious, but the email was blocked before delivery, so there was no host exposure and no containment was required. Actions: added artifacts — SMTP IP, sender, sender domain, ZIP MD5, PDF MD5 and C2 IP; recommended blocking the sender/domain/SMTP IP and C2, keeping the message blocked, and checking for other recipients of the same sender/subject. No escalation ticket raised.

**What I'd tell the user:** nothing needed here since the mail never reached them. If someone gets a similar "vaccine" email, don't open the ZIP — report it.

## 5. If it had needed escalation (it did not — blocked before delivery)

Facts I would hand to L2:

- **Alert:** SOC140 Phishing Mail Detected — Suspicious Task Scheduler, Event ID 82, 2021-03-21 12:26:57 +03:00, Medium, Exchange.
- **Message:** `sender@example.org` → `user03@example.com`, subject "COVID19 Vaccine", source SMTP IP `203.0.113.60`.
- **Attachment:** password-protected ZIP (`72c812cf21909a48eb9cceb9e04b865d`, password `infected`) containing `Material.pdf` — flagged malicious; sandbox shows a C2 callback attempt to `a[.]pomf[.]cat` (`69.39.225.3`).
- **Delivery:** Device Action **Blocked**; logs show the SMTP connection to the internal mail server, no delivery to the user.
- **Recommended:** keep blocked/quarantined; block sender, domain, SMTP IP and C2; hunt for other recipients; no endpoint containment needed unless a copy was delivered.
- **Unknown:** there is no endpoint telemetry because the email never reached a host.

## 6. What I'd do differently

I would confirm quarantine status in the mail gateway and check for other recipients in the same campaign earlier. I would also search the mail logs for the same sender, subject or attachment hash across the org, to make sure no other mailbox received it before the filter updated. If the sample had not been available on public sandboxes, I would detonate the ZIP/PDF in the lab sandbox before closing.

**What still confused me:** "Blocked" made me double-check whether it should be a false positive. It shouldn't — blocked is what the gateway did, not whether the file is dangerous. I think this one is right, but I'd confirm the quarantine status in the gateway if I had access to the real console.
