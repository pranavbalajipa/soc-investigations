# Alert 04 — Failed RDP logins, then a successful login (CVE-2024-49138 exploit)

**Source:** LetsDefend SOC practice alert — SOC335 CVE-2024-49138 Exploitation Detected (Event ID 313)
**Alert time:** 2025-01-22 02:37:00 +03:00 · **Reviewed:** 2026-12-26
**Affected asset:** `workstation04` (`192.0.2.40`), user `user04`
**Result:** True positive · Playbook 15/15 points (100%) · host contained, ticket created

> Hostname, username and internal IP are changed to example values. Malicious external addresses are defanged. Everything else is from the alert as I saw it.

**Short version:** A medium alert fired because `svohost.exe` — a name made to look like `svchost.exe` — was running from `C:\temp\service_installer\`, started by PowerShell. Its hash is a known exploit for CVE-2024-49138. The logs showed an external IP brute-forcing RDP, failing on `admin` and `guest`, then logging in as `user04`. Terminal history showed PowerShell downloading and uneziping the payload right after. I contained the host and created a ticket.

**Tools I used:** LetsDefend (Log Management, Endpoint Security, Threat Intel), VirusTotal.

## 1. The signal

A Privilege Escalation alert (SOC335, Medium) fired on `svohost.exe`:

- **Alert:** SOC335 — CVE-2024-49138 Exploitation Detected, Event ID 313
- **Host:** `workstation04` (`192.0.2.40`)
- **Process:** `svohost.exe` (PID 7640) at `"C:\temp\service_installer\svohost.exe"`
- **Parent process:** `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`
- **Command line in the alert:** `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`
- **Process user:** the alert card showed the machine's default account; Endpoint Security showed `user04` — the account that logged in over RDP
- **File hash (SHA256):** `b432dcf4a0f0b601b1d79848467137a5e25cab5a0b7b1224be9d3b6540122db9`
- **Device action:** **Allowed** — not blocked
- **MITRE ATT&CK in the alert:** T1059.001, T1055, T1068, T1548, T1110
- **Trigger reason:** unusual or suspicious behaviour linked to the hash — potential exploitation of CVE-2024-49138

What looked wrong to me: `svohost.exe` is one letter away from `svchost.exe`, it runs from a temp folder named `service_installer`, PowerShell is its parent, and nothing blocked it. The alert also said the process ran as the machine's default account, but Endpoint Security said it ran as the RDP account — I wanted to know which was right.

## 2. What I checked, in order

1. Read the alert details (above). Device action was **Allowed**, so the process was not stopped.
2. Opened **Endpoint Security → workstation04 → Processes** (page 2). Found `svohost.exe`, PID 7640, at 14:37:12: image `C:\temp\service_installer\svohost.exe`, parent path `...\WINDOWSPOWERSHELL\V1.0\powershell.exe`, process user `user04`. It was still in the process list — not quarantined.
3. Checked **Endpoint Security → Terminal History**:
   - 14:36:26 `whoami.exe /priv`
   - 14:36:38 `whoami.exe`
   - 14:37:10 a PowerShell command that downloads `hxxps://files-ld[.]s3[.]us-east-2[.]amazonaws[.]com/service-installer[.]zip` to `C:\temp\service-installer.zip`, extracts it with 7-Zip using password `infected` into `C:\temp`, deletes the zip, and starts `C:\temp\service_installer\svohost.exe`
   - 14:37:59 `whoami.exe`
4. Checked **Endpoint Security → Network Action** (12 entries). The download lines up with `52.219.102[.]138` at 14:37:08 (AWS S3). After execution there were connections to `40.83.50[.]87` and `52.165.164[.]15` at 14:38:06–07, `23.62.141[.]251` at 14:38:09 and `146.75.78[.]172` at 14:38:10. There was also `169.254.169.254` (cloud instance metadata) at 14:37:04 and 14:40:04.
5. Checked the hash on **VirusTotal**: **48/69** security vendors flagged it malicious (177.50 KB, name `svohost.exe`). Tags included `cve-2024-49138`, `exploit`, `spreader` and `detect-debug-environment`; the threat categories were trojan, pua and dropper (popular label `trojan.ulise/cve202449138`). MD5 `0e66fce898aceb3f3f84e3b8a09d3367`, SHA1 `caf200972e31170c525907e0e469b531e17c319a`. The description says it is a weaponised CLFS privilege escalation exploit for CVE-2024-49138.
   **LetsDefend Threat Intel:** the hash is tagged CVE-2024-49138; the attacker IP is tagged Brute Force; the S3 domain has malicious URLs.
6. Checked **Log Management** for 2025-01-22. There were 10 events, all between `185.107.56[.]141` and `192.0.2.40`:
   - 14:35:22 — five connections from `185.107.56[.]141` to port 3389 (RDP)
   - 14:35:43 and 14:35:44 — Event 4625 failed logon, user `admin`, error `0xC000006D`
   - 14:35:46 and 14:35:48 — Event 4625 failed logon, user `guest`, error `0xC000006D`
   - 14:35:50 — Event 4624 successful logon, user `user04`, logon type 10 (RemoteInteractive), from `185.107.56[.]141`
7. Contained the host: **Endpoint Security → Containment → Host Contained**.
8. Finished the playbook: threat indicator = unknown or unexpected outgoing internet traffic; **Not Quarantined**; **Malicious**; C2 **Accessed**; containment done; added artifacts; wrote the analyst note; result **True Positive**. The case shows 15/15 points, 100%.

## 3. What I ruled out

- **A false positive or a normal Windows process** — no: `svohost.exe` is not `svchost.exe`; it is in a temp `service_installer` folder, started by PowerShell, and its hash is flagged by 48/69 vendors and tagged CVE-2024-49138.
- **A user just testing a script** — no: the logon came from an external IP after failed `admin` and `guest` attempts, and the script downloaded a password-protected archive and ran a file from it, with `whoami` before and after.
- **The malware was already blocked or quarantined** — no: the device action was Allowed, the process was still in the process list, and Defender only showed signature updates.
- **The download/C2 traffic was in Log Management** — not for this date: Log Management only had the 10 RDP brute-force/logon events. The download is visible in Terminal History and as the S3 connection in Network Action. The playbook treats the S3 URL as the C2 address; the host did access it (Terminal History shows the download), so **Accessed** was the right answer.

## 4. Decision

**True positive — host contained, ticket created.**

Actions: contained `workstation04` in Endpoint Security ("Host Contained"); added artifacts — payload URL, attacker IP `185.107.56[.]141`, MD5 of `svohost.exe`, S3 IP `52.219.102[.]138`, outbound IP `40.83.50[.]87`; recommended blocking the attacker IP and the S3 URL/domain, quarantining `svohost.exe`, resetting `user04`'s credentials, checking other hosts for the same hash/URL/IPs, and confirming the CVE-2024-49138 patch is installed.

**What I'd tell the user:** "We isolated your machine because it was logged into from an outside address and then ran a known exploit. Please don't use it until the team releases it, and your password will be reset."

## 5. Handover to L2 (ticket created)

- **Alert:** SOC335 — CVE-2024-49138 Exploitation Detected, Event ID 313, 2025-01-22 02:37:00 +03:00, Medium, Privilege Escalation. Host `workstation04` (`192.0.2.40`), user `user04`.
- **Process:** `svohost.exe` (PID 7640), `C:\temp\service_installer\svohost.exe`, parent `powershell.exe`, command line in the alert `\??\C:\Windows\system32\conhost.exe 0xffffffff -ForceV1`, Device Action **Allowed**. SHA256 `b432dcf4a0f0b601b1d79848467137a5e25cab5a0b7b1224be9d3b6540122db9`, MD5 `0e66fce898aceb3f3f84e3b8a09d3367`.
- **Threat intel:** VirusTotal 48/69 malicious (cve-2024-49138, exploit; category trojan); LetsDefend Threat Intel hash tagged CVE-2024-49138; `185.107.56[.]141` tagged Brute Force; the S3 domain has malicious URLs.
- **Timeline (timestamps as shown in the lab):** 14:35:22 RDP connections from `185.107.56[.]141`; 14:35:43–48 failed `admin`/`guest` logons (4625); 14:35:50 successful RDP logon as `user04` (4624, logon type 10); 14:36:26 `whoami /priv`; 14:36:38 `whoami`; 14:37:08 S3 IP `52.219.102[.]138` contacted; 14:37:10 PowerShell download/extract/run; 14:37:12 `svohost.exe` started (PID 7640); 14:37:59 `whoami`; 14:38:06–10 outbound connections to `40.83.50[.]87`, `52.165.164[.]15`, `23.62.141[.]251`, `146.75.78[.]172`; 14:40:04 metadata `169.254.169.254`.
- **Evidence:** Log Management — 10 events on 2025-01-22 (RDP brute force and logon); Terminal History — the PowerShell command with the S3 URL and password `infected`; Processes — `svohost.exe` running; Network Action — 12 connections.
- **Actions taken:** host contained in Endpoint Security; ticket created; playbook answered (Not Quarantined / Malicious / C2 Accessed); artifacts added.
- **Recommended / open:** block attacker IP and S3 URL/domain at proxy/firewall; quarantine `svohost.exe`; reset `user04` credentials; check other hosts for the hash, `185.107.56[.]141` and the S3 URL; verify the CVE-2024-49138 patch; check for persistence (the folder name `service_installer` suggests a service — not confirmed in this lab's data).
- **Unknown / limitation:** Log Management had no C2/download entries for this date; the download is confirmed by Terminal History and the S3 connection. The post-execution external IPs sit in Microsoft/Akamai/CDN address space in VirusTotal's relations — not confirmed as C2 from this data alone. The process user on the alert card also differed from the Endpoint Security detail (`user04`).

## 6. What I'd do differently

I would check services/autoruns for persistence earlier because of the `service_installer` folder name. I would also search proxy/DNS logs for the S3 domain and the outbound IPs across other hosts to see who else connected. And I would confirm with the asset owner whether the RDP session was expected — though brute force, then a successful logon, then malware makes this a true positive either way.

**What still confused me:** the playbook calls the S3 download link the C2 address and says Log Management shows it was accessed. In my Log Management I only found the RDP brute-force/logon events — the download was visible in Terminal History and as the S3 IP in Network Action. So "Accessed" is right, but I think of the S3 link as the payload download server rather than a classic C2. Also the alert's Process User field didn't match Endpoint Security — the hint said "see the process users", so I trusted the endpoint detail plus the logon log.
