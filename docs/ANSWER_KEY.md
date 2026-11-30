# Answer key

> Spoilers. Try the lab first.

Times are offsets from the start of the generated window (for the reference dataset in `data/`, start = 2026-11-20 00:00 UTC). Exact seconds vary slightly with `--seed`.

## Attack timeline

| Time (UTC) | Host | Account | Activity | ATT&CK | Detection |
|---|---|---|---|---|---|
| 01:00–01:40 | WEB-01 | 15 usernames | SSH password spray from 198.51.100.23 (4 attempts per user) | T1110.003 | BF-03 |
| 01:45–01:58 | WEB-01 | root | SSH brute force from 192.0.2.200, 75 attempts, **failed** | T1110.001 | BF-04 |
| 02:10–02:26 | JUMP-01 | administrator, a.patel, admin, guest | RDP brute force from 203.0.113.66, 190 failures | T1110.001 | BF-01 |
| 02:26 | JUMP-01 | **a.patel** | Successful RDP logon (type 10) from 203.0.113.66 | T1078 | BF-02 |
| 02:30 | JUMP-01 | a.patel | whoami /all, net group "Domain Admins", nltest, net view, quser | T1033, T1069, T1018 | PE-04 |
| 02:37 | JUMP-01 | a.patel | PrintSpoofer → added self to local Administrators (4732), then 4672 | T1068, T1098 | PE-01, PE-02 |
| 02:42 | JUMP-01 | a.patel | `rundll32 comsvcs.dll, MiniDump` of LSASS | T1003.001 | PE-05 |
| 03:01 | JUMP-01 → 10.10.10.0/24 | n/a | SMB sweep, many resets | T1046 | LM-02 |
| 03:05–03:35 | FILE-01, SQL-01, DC-01, HR-WS-07, WS-03, WS-11 | **it.admin** (stolen hash, NTLM) | Network logons from JUMP-01; PsExec on 3 servers, WinRM on 3 workstations | T1550.002, T1021.002, T1569.002, T1021.006 | LM-01, LM-02, LM-03 |
| 03:50 | DC-01 | it.admin | Created **svc_update** (4720) and added it to **Domain Admins** (4728) | T1136.002, T1098 | PE-01, PE-03 |
| 03:54 | DC-01 | svc_update | First logon with special privileges | T1078.002 | PE-02 |
| 04:06 | FILE-01 | it.admin | 7-Zip with password of Finance share | T1560.001 | (hunt) |
| 04:12 | FILE-01 → 203.0.113.66 | n/a | 850 MB outbound over 443 | T1048 | EX-01 |

## Part answers

**Part 1**
- 4624 logon success · 4625 logon failure · 4672 special privileges · 4688 process creation · 4720 user created · 4728/4732/4756 member added to global/local/universal group · 7045 service installed · 4769 Kerberos service ticket (noise).
- Type 2 interactive (console) · 3 network (SMB, WinRM, PsExec) · 10 RemoteInteractive (RDP).
- Servers: 10.10.1.x (DC, FILE, SQL), 10.10.20.15 (JUMP-01), 10.10.30.5 (WEB-01). Workstations: 10.10.10.x.

**Part 2**
- Normal typo failures are 1–2 per user, from 127.0.0.1. The RDP attacker produces 70–120 failures per 10-minute bucket. A threshold of 20 has a large margin on both sides.
- `0xC000006A` = wrong password for a real account (so administrator and a.patel exist). `0xC0000064` = no such user (admin, guest). An attacker learns which accounts are real from these.
- 203.0.113.66 → successful logon as **a.patel**. That's the initial access.
- 198.51.100.23 = **spray** (15 users × 4). 192.0.2.200 = **brute force** (root × 75). Scanner IPs at 1–3 attempts per hour are internet background noise; alerting on them buries analysts. Neither SSH attacker got in: the only `Accepted` events are `deploy` with a public key from JUMP-01.

**Part 3**
- Discovery: whoami, net group, net localgroup, nltest, net view, quser. Escalation tool: PrintSpoofer64.exe (SeImpersonate abuse). Credential dumping: comsvcs.dll MiniDump.
- Benign: n.garcia → *Marketing-Share* (not privileged, done by it.admin during business hours, right after creating a new-starter account). Malicious: a.patel → Administrators (self-added on JUMP-01), svc_update → Domain Admins.
- PE-02 returns **a.patel@JUMP-01** and **svc_update@DC-01**.
- svc_update: created at ~03:50 (outside business hours) by it.admin *while it.admin is logged on from JUMP-01, not IT-WS-01*; added to Domain Admins 40 seconds later; logs on from JUMP-01 minutes later. A real service account would have a change ticket and wouldn't need Domain Admins.

**Part 4**
- LM-01: **it.admin from 10.10.20.15 → 6 hosts**, NTLM. Normally it.admin logs on from 10.10.10.50 (IT-WS-01) to DC-01 and FILE-01 only, with Kerberos. A new source, new destinations and NTLM instead of Kerberos together point to pass-the-hash.
- LM-02: 10.10.20.15 touched 30+ internal IPs on 445. The resets are addresses with no host: it's a sweep, not targeted access.
- LM-03: PSEXESVC on **FILE-01, SQL-01, DC-01**.

**Part 6**
- Initial access: internet-exposed RDP on JUMP-01 with a guessable password and no lockout/MFA.
- Best containment point: at 02:26, the moment BF-02 fires. Disable a.patel, block 203.0.113.66 and isolate JUMP-01 before the LSASS dump.
- First alert: BF-01, within ~10 minutes of 02:10. Highest-confidence early alert: BF-02 at 02:26.
- Bonus: Finance share archived and 850 MB exfiltrated to the same attacker IP.

## Expected detection output

`python3 generator/validate_detections.py` prints the expected results for each detection. Your Splunk tables should contain the same entities.
