# SIEM Threat Detection Lab (Splunk)

A hands-on Splunk lab: ingest 24 hours of simulated Windows, Linux and firewall logs from a fictional company, find a multi-stage intrusion hidden in normal activity, and build the dashboards and alerts that would catch it.

**Detects:** brute force (RDP and SSH, including password spraying) · privilege escalation · lateral movement · credential dumping · data exfiltration (bonus)

## Interactive simulation

Prefer to practise in the browser first? Open [`SIEM Detection Simulation.html`](SIEM%20Detection%20Simulation.html) locally, or play it online: **[SIEM Detection Simulation](https://tabiuq.github.io/SIEM-Threat-Detection-Exercise/SIEM%20Detection%20Simulation.html)** (GitHub Pages).

## What's inside

```
generator/
  generate_logs.py           simulated log generator (Python stdlib, deterministic)
  validate_detections.py     offline check that every detection fires on the data
data/                        reference dataset (2026-11-20, seed 1337) + ground_truth.json
splunk_app/siem_threat_detection_lab/
  default/indexes.conf       index=siem_lab
  default/props.conf         3 sourcetypes: JSON, syslog and CSV parsing + field extractions
  default/savedsearches.conf 13 detections (BF-, LM-, PE-, EX-)
  default/macros.conf        `siem_index`, `internal_ip(field)`
  default/data/ui/views/     Threat Detection Overview dashboard (17 panels)
  lookups/                   privileged_accounts.csv allowlist
scripts/load_data.sh|.ps1    install the app and load the data
docs/LAB_GUIDE.md            7-part exercise with questions and deliverables
docs/ANSWER_KEY.md           full attack timeline and answers
```

## Quick start

```bash
# 1. Generate fresh data (last 24h) - or use the reference set in data/
python3 generator/generate_logs.py

# 2. Optional: confirm offline that all detections fire
python3 generator/validate_detections.py

# 3. Install the app and load the data into Splunk
SPLUNK_HOME=/opt/splunk ./scripts/load_data.sh

# 4. Open Apps → SIEM Threat Detection Lab → Threat Detection Overview
```

Requires Splunk Enterprise (the free trial works) and Python 3.8+. No Python packages needed.

## The scenario

| Stage | What happens | Log source |
|---|---|---|
| Brute force | SSH password spray and root brute force against WEB-01; RDP brute force against JUMP-01 that **succeeds** | sshd, 4625/4624, firewall |
| Privilege escalation | Discovery commands, PrintSpoofer, self-add to local Administrators, LSASS dump, new account added to Domain Admins | 4688, 4732, 4672, 4720, 4728 |
| Lateral movement | Stolen admin hash used from the jump server to 6 hosts over SMB/PsExec and WinRM, plus an internal SMB sweep | 4624 type 3, 7045, firewall |
| Exfiltration | 850 MB from the file server to the attacker | firewall |

Benign look-alikes are included on purpose (password typos, internet SSH scanners, real admin activity, a legitimate new hire account) so detections have to be tuned, not just written.

## Detections

| ID | Detection | Logic | ATT&CK |
|---|---|---|---|
| BF-01 | Windows brute force | ≥20 × 4625 from one source in 10 min | T1110.001 |
| BF-02 | Brute force then success | external source with ≥10 failures **and** a 4624 | T1110, T1078 |
| BF-03 | SSH password spray | one source, ≥10 distinct usernames | T1110.003 |
| BF-04 | SSH brute force | one source, ≥30 attempts, ≤3 usernames | T1110.001 |
| LM-01 | Network logon fan-out | one account + source, type-3 logons to ≥3 hosts | T1021.002, T1550.002 |
| LM-02 | Admin-port fan-out | internal source → 445/135/5985/3389 on ≥5 internal hosts | T1046, T1021 |
| LM-03 | PsExec service install | 7045 with PSEXESVC | T1569.002 |
| PE-01 | Privileged group change | 4728/4732/4756 to admin groups | T1098 |
| PE-02 | Unexpected special privileges | 4672 for accounts not in allowlist lookup | T1078.002 |
| PE-03 | New accounts | 4720, correlated with later privileged group adds | T1136.002 |
| PE-04 | Discovery by non-admin | whoami / net group / nltest / quser outside allowlist | T1087, T1069, T1018 |
| PE-05 | LSASS credential dumping | comsvcs.dll MiniDump, procdump, sekurlsa | T1003.001 |
| EX-01 | Large outbound transfer | >100 MB internal → external | T1048 |

Validated against the reference dataset: every detection returns the attacker activity and none of the benign look-alikes (`validate_detections.py`, which mirrors the SPL logic).

## Example SPL

Brute force followed by a successful logon (BF-02):

```spl
`siem_index` sourcetype=siem:wineventlog (EventCode=4624 OR EventCode=4625) IpAddress=* IpAddress!="-"
| where NOT `internal_ip(IpAddress)`
| stats count(eval(EventCode=4625)) AS failures
        count(eval(EventCode=4624)) AS successes
        values(eval(if(EventCode=4624, TargetUserName, null()))) AS compromised_accounts
        by IpAddress ComputerName
| where failures>=10 AND successes>0
```

Lateral movement fan-out (LM-01):

```spl
`siem_index` sourcetype=siem:wineventlog EventCode=4624 LogonType=3
| stats dc(ComputerName) AS host_count values(ComputerName) AS destinations by TargetUserName IpAddress
| where host_count>=3
```

## Dashboard

**Threat Detection Overview** has:
- KPI tiles (failed logons, brute-force sources, maximum lateral fan-out, privileged group changes)
- a brute-force time chart, plus brute-force and SSH spray/brute-force tables
- lateral movement panels: logon fan-out, admin-port fan-out over time, PsExec installs
- privilege escalation panels: group changes, unexpected 4672, discovery and credential-dumping commands
- an account timeline driven by a drilldown token
- tunable threshold inputs

Add your own screenshots to `docs/screenshots/` after running the lab.

## Data and safety

All data is synthetic. Hostnames, users and the company are fictional; external IPs come from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), which are reserved and route nowhere.
