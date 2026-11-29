# Lab guide

You are a SOC analyst at Northbridge Logistics (fictional). Overnight, something happened. You have 24 hours of Windows Security events, Linux SSH logs and firewall logs in Splunk. Your job: find the attack, reconstruct it, and build detections and a dashboard so it gets caught automatically next time.

Work through the parts in order. Write the SPL yourself first. The app's saved searches are the reference solutions; open them only after you've tried.

**Time:** 3–5 hours · **Level:** beginner to intermediate SPL

---

## Part 0 — Setup (20 min)

1. Install **Splunk Enterprise** (free 60-day trial, which converts to Splunk Free) on your machine or a VM. 4 GB RAM is enough.
2. Generate data. The default window is the last 24 hours, so "Last 24 hours" time ranges work:
   ```bash
   python3 generator/generate_logs.py
   ```
3. Install the app and load the data:
   ```bash
   SPLUNK_HOME=/opt/splunk ./scripts/load_data.sh          # Linux/macOS
   .\scripts\load_data.ps1 -SplunkHome "C:\Program Files\Splunk"   # Windows
   ```
   **Manual alternative:** copy `splunk_app/siem_threat_detection_lab` into `$SPLUNK_HOME/etc/apps/`, restart Splunk, then *Settings → Add Data → Upload* each file into index `siem_lab` with sourcetypes `siem:wineventlog`, `siem:linux:secure` and `siem:network`.
4. Sanity check (time range: All time):
   ```spl
   index=siem_lab | stats count by sourcetype
   ```
   You should see three sourcetypes with roughly 2,200 / 250 / 4,800 events.

**Checkpoint:** run `python3 generator/validate_detections.py`. It confirms offline that every attack stage is present in your data.

## Part 1 — Get to know the data (30 min)

Before hunting, learn what normal looks like.

```spl
index=siem_lab sourcetype=siem:wineventlog | stats count by EventCode | sort - count
index=siem_lab sourcetype=siem:wineventlog EventCode=4624 | stats count by LogonType
index=siem_lab sourcetype=siem:network | top dest_port
index=siem_lab sourcetype=siem:linux:secure | stats count by ssh_action
```

**Questions**
1. What do Event IDs 4624, 4625, 4672, 4688, 4720, 4728, 4732 and 7045 mean?
2. What's the difference between logon types 2, 3 and 10?
3. Which hosts are servers and which are workstations? (Hint: IP ranges.)
4. What does a normal user's day look like? Pick one user and chart their activity with `timechart`.

## Part 2 — Brute force (45 min)

### 2a. Windows

Start broad: `index=siem_lab EventCode=4625 | stats count by IpAddress`. Then:

1. Bucket failures into 10-minute windows (`bin _time span=10m`) and count by source. Where would you set a threshold so normal typos don't alert?
2. Which accounts were targeted? What do the SubStatus codes `0xC000006A` and `0xC0000064` tell you?
3. **The key question:** did any brute-force source eventually *succeed*? Build a search that finds sources with many 4625s *and* at least one 4624. Hint: `stats count(eval(EventCode=4625)) AS failures count(eval(EventCode=4624)) AS successes by IpAddress`.

### 2b. Linux SSH

1. Two external IPs attacked WEB-01 in very different ways. Use `stats count dc(user) by src_ip` to tell **password spraying** (many users, few attempts) from **brute force** (one user, many attempts).
2. Plenty of other IPs also fail a few times every hour. Why shouldn't those alert?
3. Did either SSH attacker get in? Prove it with `ssh_action=Accepted`.

**Deliverable:** saved searches BF-01 to BF-04 (your versions).

## Part 3 — Privilege escalation (45 min)

The brute-forced account was an ordinary user. Find out what happened after logon.

1. List every process the compromised account ran on the host it logged into (`EventCode=4688`). Which commands are discovery? Which one is a privilege-escalation tool? Which one dumps credentials?
2. Find privileged group changes: `EventCode IN (4728, 4732, 4756)`. Not every group change is bad. Which is benign and why?
3. Event 4672 ("special privileges assigned") fires for admins all the time. Use the `privileged_accounts` lookup to show only accounts that *shouldn't* get special privileges:
   ```spl
   ... | lookup privileged_accounts account AS SubjectUserName OUTPUT role | where isnull(role)
   ```
4. Two accounts were created (4720). Which one is the attacker's persistence, and what evidence besides the name proves it?

**Deliverable:** PE-01 to PE-05.

## Part 4 — Lateral movement (45 min)

1. Find accounts that log on over the network (type 3) to an unusual number of hosts **from the same source**. Who? From where? To which hosts?
2. Why is a domain admin account logging on from the jump server suspicious, when it normally logs on from IT-WS-01?
3. Switch to firewall data. Find internal hosts that connect to SMB/RPC/WinRM/RDP ports on many other internal hosts. What do the refused connections tell you about the attacker's technique?
4. Find PsExec activity (Event 7045, service `PSEXESVC`). On which hosts did the attacker get remote code execution?

**Deliverable:** LM-01 to LM-03.

## Part 5 — Build the dashboard (60 min)

Build your own dashboard first (*Dashboards → Create New Dashboard*; Classic or Dashboard Studio), then compare with the app's **Threat Detection Overview**.

Minimum requirements:
- KPI tiles: failed logons, brute-force sources, maximum lateral fan-out, privileged group changes
- One time chart that makes the brute-force spike obvious
- One table per tactic: brute force, lateral movement, privilege escalation
- Inputs: time range picker and at least one **tunable threshold** token
- A drilldown: clicking an account filters an "account timeline" panel

## Part 6 — Reconstruct and report (45 min)

Using only your Splunk results, write an incident timeline (UTC) and a short report:

| Time | Host | Account | Activity | ATT&CK | Evidence (search) |
|---|---|---|---|---|---|

Then answer:
1. What was the initial access vector, and what control would have stopped it? (MFA on RDP, account lockout, no internet-exposed RDP, a VPN.)
2. At what point could you have contained the attack with the least damage?
3. Which of your detections would have fired first? How many minutes after the first malicious event?
4. Bonus: what happened at the end? (Hint: `bytes_out`.)

Check yourself against `docs/ANSWER_KEY.md` and `data/ground_truth.json`.

## Part 7 — Make them real alerts (optional, 20 min)

1. Regenerate data with the default start (last 24h) and reload it into a fresh index.
2. Open *Settings → Searches, reports, and alerts*, pick BF-02, PE-01 and LM-03, set *Schedule* to every 15 minutes over the last 24 hours, and add an action (email or "Add to Triggered Alerts").
3. Tune: change thresholds, add the scanner IPs to an allowlist lookup, and document every false positive you suppressed and why.

---

### Stretch goals
- Map each detection to the Splunk Common Information Model (`Authentication`, `Network_Traffic`, `Change`) and rewrite it with `tstats`.
- Write the same detections as **Sigma** rules.
- Add a risk score per entity (`eval risk=...`, then `stats sum(risk) by user`), the approach behind risk-based alerting.
- Replace the generator data with real logs from a home lab (Sysmon + Universal Forwarder).
