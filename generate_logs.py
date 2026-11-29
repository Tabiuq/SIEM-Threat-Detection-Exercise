#!/usr/bin/env python3
"""
SIEM Threat Detection Lab - simulated log generator.

Produces 24 hours of realistic background activity for a fictional company
(Northbridge Logistics) with a multi-stage intrusion hidden inside it:

  1. SSH password spraying + brute force against an internet-facing Linux server
  2. RDP brute force against a jump server, ending in a successful logon
  3. Discovery commands and credential dumping on the jump server
  4. Privilege escalation: local admin add, new domain account, Domain Admins add
  5. Lateral movement over SMB/WinRM with PsExec-style service installs
  6. A large outbound transfer from the file server (bonus: exfiltration)

Outputs (in --out, default ../data):
  windows_security.json   Windows Security/System events, one JSON object per line
  linux_secure.log        sshd syslog lines
  network_traffic.csv     firewall connection logs
  ground_truth.json       answer key: attacker IPs, accounts, hosts, timeline

Standard library only. Deterministic for a given --seed and --start.

Usage:
  python3 generate_logs.py                         # start = 24h before now (UTC)
  python3 generate_logs.py --start 2026-11-20T00:00:00Z --seed 42
"""
import argparse
import csv
import datetime as dt
import json
import os
import random

DOMAIN = "NORTHBRIDGE"

# ---------------------------------------------------------------- environment
USERS = ["j.smith", "a.patel", "m.okafor", "l.chen", "r.garcia", "k.nguyen", "d.miller", "s.kowalski",
         "t.brown", "e.wilson", "p.santos", "h.kim", "b.taylor", "c.martin", "f.ahmed", "g.lopez",
         "n.white", "o.harris", "v.clark", "w.lewis"]
WORKSTATIONS = {f"WS-{i:02d}": f"10.10.10.{10 + i}" for i in range(1, 21)}
USER_HOST = {u: h for u, h in zip(USERS, WORKSTATIONS)}
SERVERS = {
    "DC-01": "10.10.1.10", "FILE-01": "10.10.1.20", "SQL-01": "10.10.1.30",
    "JUMP-01": "10.10.20.15", "WEB-01": "10.10.30.5", "IT-WS-01": "10.10.10.50", "HR-WS-07": "10.10.10.47",
}
ALL_HOSTS = {**WORKSTATIONS, **SERVERS}
ADMIN = "it.admin"
INTERNET = ["142.250.72.14", "151.101.1.69", "13.107.42.14", "104.16.132.229", "52.94.236.248",
            "23.215.0.136", "172.217.164.110", "140.82.112.3"]

ATTACKER_RDP = "203.0.113.66"      # RFC 5737 documentation ranges - not real hosts
ATTACKER_SPRAY = "198.51.100.23"
ATTACKER_SSH_BRUTE = "192.0.2.200"
SCANNERS = ["198.51.100.77", "203.0.113.140", "192.0.2.31", "198.51.100.180"]

LOGON_FAIL_STATUS = {"bad_password": ("0xC000006D", "0xC000006A"), "no_user": ("0xC000006D", "0xC0000064")}


class Gen:
    def __init__(self, start, seed):
        self.start = start
        self.rng = random.Random(seed)
        self.win, self.net, self.ssh = [], [], []
        self.pid = 4000

    # ---- helpers
    def t(self, hours, jitter_s=0):
        return self.start + dt.timedelta(hours=hours, seconds=self.rng.uniform(0, jitter_s))

    def ev(self, when, code, host, **kw):
        rec = {"timestamp": when, "EventCode": code, "ComputerName": host,
               "Channel": "System" if code == 7045 else "Security"}
        rec.update(kw)
        self.win.append(rec)

    def logon(self, when, host, user, src_ip, ltype, pkg="Kerberos", ws="-"):
        self.ev(when, 4624, host, TargetUserName=user, TargetDomainName=DOMAIN, LogonType=ltype,
                IpAddress=src_ip, WorkstationName=ws, AuthenticationPackageName=pkg)

    def fail(self, when, host, user, src_ip, ltype, why="bad_password", ws="-"):
        st, sub = LOGON_FAIL_STATUS[why]
        self.ev(when, 4625, host, TargetUserName=user, TargetDomainName=DOMAIN, LogonType=ltype,
                IpAddress=src_ip, WorkstationName=ws, Status=st, SubStatus=sub, AuthenticationPackageName="NTLM")

    def priv(self, when, host, user):
        self.ev(when, 4672, host, SubjectUserName=user, SubjectDomainName=DOMAIN,
                PrivilegeList="SeDebugPrivilege SeBackupPrivilege SeRestorePrivilege SeTakeOwnershipPrivilege")

    def proc(self, when, host, user, image, cmd, parent="C:\\Windows\\explorer.exe"):
        self.pid += self.rng.randint(4, 40)
        self.ev(when, 4688, host, SubjectUserName=user, SubjectDomainName=DOMAIN, NewProcessName=image,
                CommandLine=cmd, ParentProcessName=parent, NewProcessId=hex(self.pid))

    def conn(self, when, src, dst, dport, proto="tcp", action="allowed", bytes_out=None, bytes_in=None, app=""):
        self.net.append({
            "timestamp": when, "src_ip": src, "src_port": self.rng.randint(49152, 65535), "dest_ip": dst,
            "dest_port": dport, "protocol": proto, "action": action,
            "bytes_out": bytes_out if bytes_out is not None else self.rng.randint(200, 6000),
            "bytes_in": bytes_in if bytes_in is not None else self.rng.randint(400, 40000),
            "duration": round(self.rng.uniform(0.01, 4.0), 3), "app": app})

    def sshd(self, when, host, msg):
        self.pid += 1
        self.ssh.append((when, f"{host.lower()} sshd[{self.pid}]: {msg}"))

    # ---------------------------------------------------------------- baseline
    def baseline(self):
        r = self.rng
        for user, host in USER_HOST.items():
            ip = WORKSTATIONS[host]
            arrive = r.uniform(7.5, 9.5)
            leave = r.uniform(16.5, 18.5)
            if r.random() < 0.12:                      # an honest typo in the morning
                for _ in range(r.randint(1, 2)):
                    self.fail(self.t(arrive - 0.01, 30), host, user, "127.0.0.1", 2, ws=host)
            self.logon(self.t(arrive), host, user, "127.0.0.1", 2, ws=host)
            # network logons to file server and DC (2 hosts - normal)
            for h in range(int(arrive), int(leave)):
                if r.random() < 0.5:
                    self.logon(self.t(h, 3600), "FILE-01", user, ip, 3, ws=host)
                    self.conn(self.t(h, 3600), ip, SERVERS["FILE-01"], 445, app="smb")
                if r.random() < 0.3:
                    self.logon(self.t(h, 3600), "DC-01", user, ip, 3, ws=host)
                    self.conn(self.t(h, 3600), ip, SERVERS["DC-01"], 445, app="smb")
                for _ in range(r.randint(8, 20)):
                    self.conn(self.t(h, 3600), ip, r.choice(INTERNET), r.choice([443, 443, 443, 80]),
                              app=r.choice(["ssl", "ssl", "http"]))
                for _ in range(r.randint(4, 10)):
                    self.conn(self.t(h, 3600), ip, SERVERS["DC-01"], 53, proto="udp", bytes_out=80, bytes_in=160, app="dns")
                self.conn(self.t(h, 3600), ip, SERVERS["DC-01"], 88, app="kerberos")
                for _ in range(r.randint(3, 6)):
                    self.ev(self.t(h, 3600), 4769, "DC-01", TargetUserName=f"{user}@NORTHBRIDGE.LOCAL",
                            ServiceName=r.choice(["FILE-01$", "DC-01$", "SQL-01$", "krbtgt"]),
                            IpAddress=f"::ffff:{ip}", TicketEncryptionType="0x12", Status="0x0")
                self.conn(self.t(h, 3600), ip, SERVERS["DC-01"], 389, app="ldap")
                for img, cmd in r.choices([
                        ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE"),
                        ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe"),
                        ("C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "EXCEL.EXE /e"),
                        ("C:\\Windows\\System32\\notepad.exe", "notepad.exe"),
                        ("C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE", "WINWORD.EXE /n"),
                        ("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs -p"),
                        ("C:\\Program Files\\Microsoft\\Teams\\ms-teams.exe", "ms-teams.exe")], k=r.randint(3, 7)):
                    self.proc(self.t(h, 3600), host, user, img, cmd)

        # legitimate admin activity from IT-WS-01 (touches only DC-01 and FILE-01)
        it_ip = SERVERS["IT-WS-01"]
        for h in [9, 11, 14, 16]:
            for host in ["DC-01", "FILE-01"]:
                when = self.t(h, 1800)
                self.logon(when, host, ADMIN, it_ip, 3, ws="IT-WS-01")
                self.priv(when, host, ADMIN)
                self.conn(when, it_ip, SERVERS[host], 5985, app="winrm")
        self.logon(self.t(9.1), "JUMP-01", ADMIN, it_ip, 10, pkg="Negotiate", ws="IT-WS-01")
        self.priv(self.t(9.1), "JUMP-01", ADMIN)
        self.conn(self.t(9.1), it_ip, SERVERS["JUMP-01"], 3389, app="rdp", bytes_in=900000)
        self.proc(self.t(9.15), "JUMP-01", ADMIN, "C:\\Windows\\System32\\whoami.exe", "whoami", "C:\\Windows\\System32\\cmd.exe")
        self.proc(self.t(9.2), "JUMP-01", ADMIN, "C:\\Windows\\System32\\ipconfig.exe", "ipconfig /all", "C:\\Windows\\System32\\cmd.exe")
        # legitimate account creation and non-privileged group change
        self.ev(self.t(10.25), 4720, "DC-01", SubjectUserName=ADMIN, SubjectDomainName=DOMAIN,
                TargetUserName="n.garcia", TargetDomainName=DOMAIN)
        self.ev(self.t(10.3), 4728, "DC-01", SubjectUserName=ADMIN, SubjectDomainName=DOMAIN,
                MemberName=f"CN=n.garcia,OU=Staff,DC=northbridge,DC=local", TargetUserName="Marketing-Share",
                TargetGroupName="Marketing-Share")

        # SYSTEM special logons all day on servers
        for host in ["DC-01", "FILE-01", "SQL-01", "JUMP-01"]:
            for h in range(24):
                self.priv(self.t(h, 3600), host, "SYSTEM")
        # nightly backup service account (expected privileged account)
        for host in ["FILE-01", "SQL-01"]:
            self.logon(self.t(1.0, 120), host, "svc_backup", SERVERS["DC-01"], 3, ws="DC-01")
            self.priv(self.t(1.0, 120), host, "svc_backup")
            self.conn(self.t(1.0, 120), SERVERS["DC-01"], SERVERS[host], 445, bytes_in=250_000_000, app="smb")

        # Linux: legit deploy key logins + background internet scanning noise
        for h in range(24):
            if r.random() < 0.4:
                self.sshd(self.t(h, 3600), "WEB-01", f"Accepted publickey for deploy from {SERVERS['JUMP-01']} port {r.randint(40000, 60000)} ssh2: ED25519 SHA256:k3yF1ng3rpr1nt")
            for s in r.sample(SCANNERS, 2):              # 1-3 attempts each: noise, below threshold
                for _ in range(r.randint(1, 3)):
                    u = r.choice(["root", "admin", "ubuntu", "test"])
                    when = self.t(h, 3600)
                    self.sshd(when, "WEB-01", f"Failed password for {'invalid user ' if u != 'root' else ''}{u} from {s} port {r.randint(30000, 65000)} ssh2")
                    self.conn(when, s, SERVERS["WEB-01"], 22, app="ssh", bytes_out=2000, bytes_in=2500)
            for s in r.sample(SCANNERS, 1):              # blocked RDP/SMB probes at the firewall
                for port in [3389, 445, 23]:
                    self.conn(self.t(h, 3600), s, SERVERS["JUMP-01"] if port == 3389 else SERVERS["WEB-01"], port,
                              action="blocked" if port != 3389 else "allowed", bytes_out=60, bytes_in=0, app="")

    # ---------------------------------------------------------------- attack
    def attack(self):
        r = self.rng
        jump_ip = SERVERS["JUMP-01"]

        # Stage 1a: SSH password spray 01:00-01:40 (many users, few tries each)
        spray_users = ["root", "admin", "ubuntu", "deploy", "oracle", "postgres", "git", "jenkins",
                       "test", "user", "ec2-user", "backup", "ftp", "www-data", "support"]
        for i, u in enumerate(spray_users):
            for k in range(4):
                when = self.t(1.0 + (i * 4 + k) * 0.011, 20)
                inval = "" if u in ("root", "deploy", "www-data", "backup") else "invalid user "
                self.sshd(when, "WEB-01", f"Failed password for {inval}{u} from {ATTACKER_SPRAY} port {r.randint(30000, 65000)} ssh2")
                self.conn(when, ATTACKER_SPRAY, SERVERS["WEB-01"], 22, app="ssh", bytes_out=2100, bytes_in=2600)

        # Stage 1b: SSH brute force on root 01:45-01:55, never succeeds
        for k in range(75):
            when = self.t(1.75 + k * 0.0022, 6)
            self.sshd(when, "WEB-01", f"Failed password for root from {ATTACKER_SSH_BRUTE} port {r.randint(30000, 65000)} ssh2")
            self.conn(when, ATTACKER_SSH_BRUTE, SERVERS["WEB-01"], 22, app="ssh", bytes_out=2100, bytes_in=2600)
        self.sshd(self.t(1.97), "WEB-01", f"Disconnecting authenticating user root {ATTACKER_SSH_BRUTE} port 52211: Too many authentication failures [preauth]")

        # Stage 2: RDP brute force on JUMP-01 02:10-02:26, then success as a.patel
        targets = ["administrator"] * 40 + ["a.patel"] * 120 + ["guest"] * 10 + ["admin"] * 20
        r.shuffle(targets)
        for k, u in enumerate(targets):
            when = self.t(2.166 + k * 0.0014, 4)
            self.fail(when, "JUMP-01", u, ATTACKER_RDP, 10, why="no_user" if u in ("admin", "guest") else "bad_password", ws="kali")
            self.conn(when, ATTACKER_RDP, jump_ip, 3389, app="rdp", bytes_out=3000, bytes_in=4000)
        t_success = self.t(2.44)
        self.logon(t_success, "JUMP-01", "a.patel", ATTACKER_RDP, 10, pkg="Negotiate", ws="kali")
        self.conn(t_success, ATTACKER_RDP, jump_ip, 3389, app="rdp", bytes_out=2_400_000, bytes_in=18_000_000)

        # Stage 3: discovery + local privilege escalation + credential dumping on JUMP-01
        cmd = "C:\\Windows\\System32\\cmd.exe"
        recon = [("whoami.exe", "whoami /all"), ("net.exe", 'net group "Domain Admins" /domain'),
                 ("net.exe", "net localgroup administrators"), ("nltest.exe", "nltest /dclist:northbridge.local"),
                 ("net.exe", "net view /all"), ("quser.exe", "quser")]
        for i, (img, c) in enumerate(recon):
            self.proc(self.t(2.5 + i * 0.01, 20), "JUMP-01", "a.patel", f"C:\\Windows\\System32\\{img}", c, cmd)
        t_pe = self.t(2.62)
        self.proc(t_pe, "JUMP-01", "a.patel", "C:\\Users\\a.patel\\AppData\\Local\\Temp\\PrintSpoofer64.exe",
                  "PrintSpoofer64.exe -i -c cmd", cmd)
        self.ev(self.t(2.63), 4732, "JUMP-01", SubjectUserName="a.patel", SubjectDomainName=DOMAIN,
                MemberName=f"{DOMAIN}\\a.patel", TargetUserName="Administrators", TargetGroupName="Administrators")
        self.priv(self.t(2.64), "JUMP-01", "a.patel")
        self.proc(self.t(2.7), "JUMP-01", "a.patel", "C:\\Windows\\System32\\rundll32.exe",
                  "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 664 C:\\Windows\\Temp\\lsass.dmp full", cmd)

        # Stage 4: lateral movement as it.admin (stolen hash) from JUMP-01, 03:05-03:40
        lateral = ["FILE-01", "SQL-01", "DC-01", "HR-WS-07", "WS-03", "WS-11"]
        for i, host in enumerate(lateral):
            when = self.t(3.08 + i * 0.09, 60)
            self.logon(when, host, ADMIN, jump_ip, 3, pkg="NTLM", ws="JUMP-01")
            self.priv(when, host, ADMIN)
            self.conn(when, jump_ip, ALL_HOSTS[host], 445, app="smb", bytes_out=r.randint(300_000, 900_000))
            self.conn(when, jump_ip, ALL_HOSTS[host], 135, app="dce_rpc")
            if host in ("FILE-01", "DC-01", "SQL-01"):
                self.ev(when + dt.timedelta(seconds=4), 7045, host, ServiceName="PSEXESVC",
                        ImagePath="%SystemRoot%\\PSEXESVC.exe", ServiceType="user mode service",
                        StartType="demand start", SubjectUserName=ADMIN)
                self.proc(when + dt.timedelta(seconds=6), host, ADMIN, "C:\\Windows\\PSEXESVC.exe", "PSEXESVC.exe",
                          "C:\\Windows\\System32\\services.exe")
                self.proc(when + dt.timedelta(seconds=9), host, ADMIN, "C:\\Windows\\System32\\cmd.exe",
                          "cmd.exe /c hostname & whoami", "C:\\Windows\\PSEXESVC.exe")
            else:
                self.conn(when, jump_ip, ALL_HOSTS[host], 5985, app="winrm")
                self.proc(when + dt.timedelta(seconds=5), host, ADMIN,
                          "C:\\Windows\\System32\\wsmprovhost.exe", "wsmprovhost.exe -Embedding",
                          "C:\\Windows\\System32\\svchost.exe")
        # internal SMB sweep from JUMP-01 (many refused)
        for i in range(11, 41):
            ip = f"10.10.10.{i}"
            self.conn(self.t(3.02 + i * 0.0005, 5), jump_ip, ip, 445,
                      action="allowed" if ip in WORKSTATIONS.values() else "reset", bytes_out=74, bytes_in=0, app="smb")

        # Stage 5: persistence via new domain admin 03:50
        t_new = self.t(3.83)
        self.ev(t_new, 4720, "DC-01", SubjectUserName=ADMIN, SubjectDomainName=DOMAIN,
                TargetUserName="svc_update", TargetDomainName=DOMAIN)
        self.ev(t_new + dt.timedelta(seconds=40), 4728, "DC-01", SubjectUserName=ADMIN, SubjectDomainName=DOMAIN,
                MemberName="CN=svc_update,CN=Users,DC=northbridge,DC=local", TargetUserName="Domain Admins",
                TargetGroupName="Domain Admins")
        t_sv = self.t(3.9)
        self.logon(t_sv, "DC-01", "svc_update", jump_ip, 3, pkg="NTLM", ws="JUMP-01")
        self.priv(t_sv, "DC-01", "svc_update")

        # Stage 6 (bonus): staging + exfil from FILE-01 to attacker 04:10
        self.proc(self.t(4.1), "FILE-01", ADMIN, "C:\\Program Files\\7-Zip\\7z.exe",
                  "7z.exe a -p C:\\PerfLogs\\fin.7z D:\\Shares\\Finance\\*", "C:\\Windows\\PSEXESVC.exe")
        self.conn(self.t(4.2), SERVERS["FILE-01"], ATTACKER_RDP, 443, app="ssl", bytes_out=850_000_000, bytes_in=120_000)

        return {
            "scenario": "Northbridge Logistics intrusion (fictional)",
            "window_start_utc": iso(self.start),
            "attacker_ips": {"rdp_brute_force": ATTACKER_RDP, "ssh_password_spray": ATTACKER_SPRAY,
                             "ssh_brute_force": ATTACKER_SSH_BRUTE},
            "compromised_accounts": ["a.patel (RDP brute force)", "it.admin (credential dump / pass-the-hash)"],
            "attacker_created_account": "svc_update",
            "initial_access_host": "JUMP-01",
            "lateral_movement": {"source": f"JUMP-01 ({jump_ip})", "destinations": lateral},
            "psexec_hosts": ["FILE-01", "SQL-01", "DC-01"],
            "privilege_escalation": [
                "a.patel added to local Administrators on JUMP-01 (4732) after PrintSpoofer",
                "LSASS dumped via comsvcs.dll MiniDump on JUMP-01 (4688)",
                "svc_update created (4720) and added to Domain Admins (4728) on DC-01",
            ],
            "exfiltration": {"from": "FILE-01", "to": ATTACKER_RDP, "bytes": 850_000_000},
            "benign_lookalikes": [
                "Scanner IPs with 1-3 SSH failures per hour (below threshold)",
                "Morning password typos on workstations",
                "it.admin admin logons from IT-WS-01 to DC-01 and FILE-01",
                "it.admin running whoami/ipconfig on JUMP-01 at ~09:10",
                "n.garcia account creation and Marketing-Share group add",
                "svc_backup nightly privileged logons",
            ],
            "timeline_utc": [
                [iso(self.t(1.0)), "SSH password spray from 198.51.100.23 against WEB-01 (T1110.003)"],
                [iso(self.t(1.75)), "SSH brute force of root from 192.0.2.200, unsuccessful (T1110.001)"],
                [iso(self.t(2.166)), "RDP brute force from 203.0.113.66 against JUMP-01 (T1110.001)"],
                [iso(t_success), "Successful RDP logon as a.patel from 203.0.113.66 (T1078)"],
                [iso(self.t(2.5)), "Discovery: whoami, net group, nltest (T1087, T1018)"],
                [iso(t_pe), "Local privilege escalation, a.patel added to Administrators (T1068, T1098)"],
                [iso(self.t(2.7)), "LSASS memory dump (T1003.001)"],
                [iso(self.t(3.02)), "SMB sweep of 10.10.10.0/24 from JUMP-01 (T1046)"],
                [iso(self.t(3.08)), "Lateral movement as it.admin: PsExec + WinRM to 6 hosts (T1021.002, T1569.002, T1021.006)"],
                [iso(t_new), "svc_update created and added to Domain Admins (T1136.002, T1098)"],
                [iso(self.t(4.2)), "850 MB sent from FILE-01 to 203.0.113.66 (T1048)"],
            ],
        }


def iso(d):
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def main():
    ap = argparse.ArgumentParser(description="Generate SIEM lab data")
    ap.add_argument("--start", help="Window start, e.g. 2026-11-20T00:00:00Z (default: 24h ago, top of hour)")
    ap.add_argument("--seed", type=int, default=1337)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
    args = ap.parse_args()

    if args.start:
        start = dt.datetime.strptime(args.start, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    else:
        start = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=24)).replace(minute=0, second=0, microsecond=0)

    g = Gen(start, args.seed)
    g.baseline()
    truth = g.attack()
    os.makedirs(args.out, exist_ok=True)

    g.win.sort(key=lambda e: e["timestamp"])
    with open(os.path.join(args.out, "windows_security.json"), "w") as fh:
        for e in g.win:
            fh.write(json.dumps({**e, "timestamp": iso(e["timestamp"])}) + "\n")

    g.ssh.sort(key=lambda x: x[0])
    with open(os.path.join(args.out, "linux_secure.log"), "w") as fh:
        for when, line in g.ssh:
            fh.write(f"{when.strftime('%Y-%m-%dT%H:%M:%SZ')} {line}\n")

    g.net.sort(key=lambda c: c["timestamp"])
    cols = ["timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "protocol", "action",
            "bytes_out", "bytes_in", "duration", "app"]
    with open(os.path.join(args.out, "network_traffic.csv"), "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=cols)
        w.writeheader()
        for c in g.net:
            w.writerow({**c, "timestamp": iso(c["timestamp"])})

    with open(os.path.join(args.out, "ground_truth.json"), "w") as fh:
        json.dump(truth, fh, indent=2)

    print(f"Window: {iso(start)} + 24h")
    print(f"  windows_security.json  {len(g.win):>7,} events")
    print(f"  linux_secure.log       {len(g.ssh):>7,} lines")
    print(f"  network_traffic.csv    {len(g.net):>7,} connections")
    print(f"  ground_truth.json      answer key (don't peek)")


if __name__ == "__main__":
    main()
