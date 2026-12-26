# Alert 02 — Phishing URL allowed, host contained

**Source:** LetsDefend SOC practice alert — SOC141 Phishing URL Detected (Event ID 86)
**Alert time:** 2021-03-22 21:23:12 +03:00 · **Reviewed:** 2026-12-20
**Affected asset:** `workstation01` (user `user02`, `192.0.2.10`)
**Result:** True positive · Playbook score 10/10 · Host contained, escalated to L2

> Internal hostnames, usernames and internal IPs are changed to example values. The phishing URL/domain is defanged. Everything else is from the alert as I saw it.

**Short version:** A proxy alert showed `workstation01` requesting a suspicious `.ru` URL that had the user's email in it — and the proxy allowed it. The URL/domain were flagged malicious, I found the same connection in the firewall and proxy logs, contained the host and escalated.

**Tools I used:** LetsDefend (Log Management, Endpoint Security), VirusTotal, Hybrid Analysis.

## 1. The signal

A proxy alert (SOC141, High) fired when `workstation01` (`192.0.2.10`, user `user02`) requested a suspicious URL:

- **Request URL (defanged):** `hxxp://mogagrocol[.]ru/wp-content/plugins/akismet/fv/index.php?email=user02@example.com`
- **Destination:** `198.51.100.25` on port 80
- **User-Agent:** `Mozilla/5.0 (Windows NT 6.1; Win64; x64) ... Chrome/79.0.3945.88 Safari/537.36`
- **Device action:** **Allowed** — the request was not blocked
- **Type / severity:** Proxy / High

What looked wrong to me: the URL pretends to be a WordPress plugin file, but it's on an external `.ru` domain, uses plain HTTP, and has the user's email address in the query string.

## 2. What I checked, in order

1. Read the alert details — user, host, request URL, destination IP, user agent and device action (Allowed).
2. Filtered **Log Management** by source address `192.0.2.10`: 7 events came back. Two matched the alert date — a Firewall event at 23:53:16 and a Proxy event at 23:53:54 with the same request URL and destination (`198.51.100.25:80`). The other 5 were older and unrelated.
3. Checked the URL and domain on **VirusTotal** and **Hybrid Analysis**: URL flagged malicious (8/94 vendors), domain flagged malicious/phishing (6/93 vendors); Hybrid Analysis marked it malicious.
4. Checked the destination IP: shared hosting in Russia (RU-CENTER). Some IP feeds were neutral, so I didn't rely on the IP — I checked the URL/domain separately.
5. Opened **Endpoint Security** for the host and started containment — status changed to **Host Contained**. Endpoint telemetry didn't record this request (a gap I couldn't see through). Terminal history showed an older `rundll32.exe` JavaScript download from a different date; I noted it for separate follow-up.

## 3. What I ruled out

- **A blocked request / false positive** — no: the proxy log shows the same request and the action was **Allowed**, so the host reached the destination.
- **A normal WordPress plugin update** — no: the path copies an Akismet plugin folder, but it's plain HTTP on an external `.ru` domain and carries the user's email in the query string. Real plugin updates don't look like this.
- **The destination IP alone as proof** — no: shared hosting, some feeds neutral. What convinced me was the flagged URL and domain, not the IP.

## 4. Decision

**True positive — host contained, escalated to L2.**

Actions: contained `workstation01` in Endpoint Security; added the URL and destination IP as artifacts; recommended blocking the domain/URL and IP at proxy/firewall, resetting `user02`'s credentials, and checking logs for other hosts contacting the same destination.

**What I'd tell the user:** "We isolated your system because it tried to reach a malicious website. Please don't use it until the team releases it, and your password will be reset."

## 5. If I escalate, what I send

- **Alert:** SOC141 Phishing URL Detected, Event ID 86, 2021-03-22 21:23:12 +03:00, High, Proxy.
- **Host:** `workstation01` / `user02` / `192.0.2.10`; Chrome 79 / Windows 7 user agent.
- **Request:** `hxxp://mogagrocol[.]ru/wp-content/plugins/akismet/fv/index.php?email=user02@example.com` → `198.51.100.25:80`; Device Action **Allowed**.
- **Log evidence:** Firewall 23:53:16 and Proxy 23:53:54 on the alert date show the same connection and URL.
- **Threat intel:** URL/domain flagged malicious/phishing on VirusTotal and Hybrid Analysis; IP is shared hosting and not conclusive alone.
- **Actions taken:** endpoint contained; URL + IP added as artifacts; recommend block domain/URL, reset credentials, review host.
- **Unknown / limitation:** endpoint telemetry did not record the request; no evidence of payload execution or credential entry was found.

## 6. What I'd do differently

I would check the endpoint visibility gap earlier and search Log Management for every other host hitting the same domain/IP before closing. I would also look for the email or message that delivered the link if it becomes available. If endpoint telemetry had been available, I would pull the process tree around the time of the proxy request to confirm whether the user clicked the link or a process made the call in the background.

**What still confused me:** the proxy log tells me the connection happened, but not *why* — I couldn't see whether the user clicked or something ran in the background. I contained the host because the request was allowed to a malicious site, not because I had proof of a click.
