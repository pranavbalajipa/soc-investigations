# Alert 02 — Phishing URL allowed, host contained

**Source:** LetsDefend SOC practice alert — SOC141 Phishing URL Detected (Event ID 86)
**Alert time:** 2021-03-22 21:23:12 +03:00 · **Reviewed:** 2026-12-20
**Affected asset:** `workstation01` (user `user02`, `192.0.2.10`)
**Result:** True positive · Playbook score 10/10

> Internal hostnames, usernames and internal IPs are changed to example values. The phishing URL/domain is defanged. Everything else is from the alert as I saw it.

## 1. The signal

A proxy alert (SOC141, High) fired when `workstation01` (`192.0.2.10`, user `user02`) requested a suspicious URL:

- **Request URL (defanged):** `hxxp://mogagrocol[.]ru/wp-content/plugins/akismet/fv/index.php?email=user02@example.com`
- **Destination:** `198.51.100.25` on port 80
- **User-Agent:** `Mozilla/5.0 (Windows NT 6.1; Win64; x64) ... Chrome/79.0.3945.88 Safari/537.36`
- **Device action:** **Allowed** — the request was not blocked
- **Type / severity:** Proxy / High

The URL looks like a WordPress plugin file but sits on an external `.ru` domain, uses plain HTTP, and embeds the user's email address as a parameter.

## 2. What I checked, in order

1. Read the alert details — user, host, request URL, destination IP, user agent and device action (Allowed).
2. Filtered **Log Management** by source address `192.0.2.10`: 7 events came back. Two matched the alert date — a Firewall event at 23:53:16 and a Proxy event at 23:53:54 with the same request URL and destination (`198.51.100.25:80`). The other 5 events were older and unrelated.
3. Checked the URL and domain on **VirusTotal** and **Hybrid Analysis**: URL flagged malicious (8/94 vendors), domain flagged malicious/phishing (6/93 vendors); Hybrid Analysis marked it malicious.
4. Checked the destination IP: shared hosting in Russia (RU-CENTER). Some IP feeds were neutral, so I did not rely on the IP alone.
5. Opened **Endpoint Security** for the host and initiated containment — status changed to **Host Contained**. Endpoint telemetry did not include this request (visibility gap). Terminal history showed an older suspicious `rundll32.exe` JavaScript download from a different date; I noted it for separate follow-up.

## 3. What I ruled out

- **A blocked request or false positive** — did not fit: the proxy log shows the same request and the action was **Allowed**, so the host reached the destination.
- **A normal WordPress plugin update** — did not fit: the path imitates an Akismet plugin folder, but it is plain HTTP on an external `.ru` domain and carries the user's email in the query string. Legitimate plugin updates do not look like this.
- **The destination IP alone as proof** — the IP is shared hosting and some feeds were neutral; the malicious URL/domain was the anchor for the verdict.

## 4. Decision

**True positive — host contained, escalate to L2.** The host made an allowed request to a URL/domain flagged as phishing, so the alert was real and the endpoint needed isolation.

Actions: contained `workstation01` in Endpoint Security; added the URL and destination IP as artifacts; recommended blocking the domain/URL and IP at proxy/firewall, resetting `user02`'s credentials, and checking logs for other hosts contacting the same destination.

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
