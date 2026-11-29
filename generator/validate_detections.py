#!/usr/bin/env python3
"""
Offline check that the generated data contains what the Splunk detections
look for. Each function mirrors one SPL search in splunk_app/.../savedsearches.conf
so you can confirm the dataset before loading it, or compare with your Splunk results.

Usage: python3 validate_detections.py [--data ../data]
"""
import argparse
import collections
import csv
import datetime as dt
import ipaddress
import json
import os
import re

PRIV_GROUPS = {"Administrators", "Domain Admins", "Enterprise Admins", "Schema Admins", "Backup Operators"}
EXPECTED_PRIV = {"SYSTEM", "it.admin", "svc_backup"}          # lookups/privileged_accounts.csv
RECON = re.compile(r"whoami|net(\.exe)?\s+(group|localgroup|view|user)|nltest|quser|dsquery", re.I)
CRED = re.compile(r"comsvcs\.dll.*minidump|lsass|sekurlsa|procdump", re.I)
SSHD = re.compile(r"^(\S+) (\S+) sshd\[\d+\]: (Failed|Accepted) (\S+) for (?:invalid user )?(\S+) from (\S+)")


def ts(s):
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ")


def bucket(t, minutes):
    return t.replace(minute=t.minute - t.minute % minutes, second=0)


def internal(ip):
    return ipaddress.ip_address(ip) in ipaddress.ip_network("10.0.0.0/8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data"))
    a = ap.parse_args()
    win = [json.loads(l) for l in open(os.path.join(a.data, "windows_security.json"))]
    net = list(csv.DictReader(open(os.path.join(a.data, "network_traffic.csv"))))
    ssh = [m.groups() for m in (SSHD.match(l) for l in open(os.path.join(a.data, "linux_secure.log"))) if m]
    truth = json.load(open(os.path.join(a.data, "ground_truth.json")))
    results, ok = {}, True

    # BF-01 Windows brute force: >=20 failures from one IP in 10 minutes
    c = collections.Counter((bucket(ts(e["timestamp"]), 10), e["IpAddress"]) for e in win if e["EventCode"] == 4625)
    results["BF-01 Windows brute force sources"] = sorted({ip for (_, ip), n in c.items() if n >= 20})

    # BF-02 Success after failures: >=10 failures and >=1 success from the same external IP
    agg = collections.defaultdict(lambda: [0, 0, set()])
    for e in win:
        if e["EventCode"] in (4624, 4625) and e.get("IpAddress") not in (None, "-", "127.0.0.1") and not internal(e["IpAddress"]):
            agg[e["IpAddress"]][0 if e["EventCode"] == 4625 else 1] += 1
            if e["EventCode"] == 4624:
                agg[e["IpAddress"]][2].add(e["TargetUserName"])
    results["BF-02 Brute force then success"] = sorted(f"{ip} -> {','.join(sorted(v[2]))}" for ip, v in agg.items() if v[0] >= 10 and v[1] > 0)

    # BF-03 / BF-04 SSH: spray (>=10 distinct users) vs brute force (>=30 tries, <=3 users)
    sa = collections.defaultdict(lambda: [0, set()])
    for _, _, act, _, user, src in ssh:
        if act == "Failed":
            sa[src][0] += 1
            sa[src][1].add(user)
    results["BF-03 SSH password spray"] = sorted(s for s, (n, u) in sa.items() if len(u) >= 10)
    results["BF-04 SSH brute force"] = sorted(s for s, (n, u) in sa.items() if n >= 30 and len(u) <= 3)

    # LM-01 One account + source logging on (type 3) to >=3 hosts
    lm = collections.defaultdict(set)
    for e in win:
        if e["EventCode"] == 4624 and e["LogonType"] == 3:
            lm[(e["TargetUserName"], e["IpAddress"])].add(e["ComputerName"])
    results["LM-01 Network logon fan-out"] = sorted(f"{u} from {ip} -> {len(h)} hosts" for (u, ip), h in lm.items() if len(h) >= 3)

    # LM-02 Internal host hitting admin ports on >=5 internal hosts
    fan = collections.defaultdict(set)
    for r in net:
        if r["dest_port"] in ("445", "135", "5985", "3389") and internal(r["src_ip"]) and internal(r["dest_ip"]):
            fan[r["src_ip"]].add(r["dest_ip"])
    results["LM-02 Admin-port fan-out"] = sorted(f"{s} -> {len(d)} hosts" for s, d in fan.items() if len(d) >= 5)

    # LM-03 PsExec-style service installs
    results["LM-03 PSEXESVC installs"] = sorted(e["ComputerName"] for e in win if e["EventCode"] == 7045 and "PSEXESVC" in e["ServiceName"].upper())

    # PE-01 Privileged group membership changes
    results["PE-01 Privileged group adds"] = sorted(f"{e['ComputerName']}: {e['MemberName']} -> {e['TargetGroupName']} by {e['SubjectUserName']}"
                                                   for e in win if e["EventCode"] in (4728, 4732, 4756) and e["TargetGroupName"] in PRIV_GROUPS)
    # PE-02 Special privileges assigned to unexpected accounts
    results["PE-02 Unexpected special privileges"] = sorted({f"{e['SubjectUserName']}@{e['ComputerName']}" for e in win
                                                            if e["EventCode"] == 4672 and e["SubjectUserName"] not in EXPECTED_PRIV})
    # PE-03 Account creation (review, not alert)
    results["PE-03 New accounts (review)"] = sorted(f"{e['TargetUserName']} by {e['SubjectUserName']}" for e in win if e["EventCode"] == 4720)
    # PE-04 Recon from non-admins, PE-05 credential dumping
    results["PE-04 Discovery by non-admin"] = sorted({e["SubjectUserName"] + "@" + e["ComputerName"] for e in win
                                                     if e["EventCode"] == 4688 and RECON.search(e["CommandLine"]) and e["SubjectUserName"] not in EXPECTED_PRIV})
    results["PE-05 Credential dumping"] = sorted({e["ComputerName"] for e in win if e["EventCode"] == 4688 and CRED.search(e["CommandLine"])})
    # EX-01 Large outbound transfer (bonus)
    results["EX-01 Large outbound (>100MB)"] = sorted(f"{r['src_ip']} -> {r['dest_ip']} {int(r['bytes_out'])//1_000_000} MB"
                                                     for r in net if int(r["bytes_out"]) > 100_000_000 and not internal(r["dest_ip"]))

    expect = {
        "BF-01 Windows brute force sources": lambda v: v == [truth["attacker_ips"]["rdp_brute_force"]],
        "BF-02 Brute force then success": lambda v: v == [f"{truth['attacker_ips']['rdp_brute_force']} -> a.patel"],
        "BF-03 SSH password spray": lambda v: v == [truth["attacker_ips"]["ssh_password_spray"]],
        "BF-04 SSH brute force": lambda v: v == [truth["attacker_ips"]["ssh_brute_force"]],
        "LM-01 Network logon fan-out": lambda v: len(v) == 1 and v[0].startswith("it.admin from 10.10.20.15 -> 6"),
        "LM-02 Admin-port fan-out": lambda v: len(v) == 1 and v[0].startswith("10.10.20.15"),
        "LM-03 PSEXESVC installs": lambda v: sorted(v) == sorted(truth["psexec_hosts"]),
        "PE-01 Privileged group adds": lambda v: len(v) == 2 and all("Marketing" not in x for x in v),
        "PE-02 Unexpected special privileges": lambda v: v == ["a.patel@JUMP-01", "svc_update@DC-01"],
        "PE-03 New accounts (review)": lambda v: len(v) == 2,
        "PE-04 Discovery by non-admin": lambda v: v == ["a.patel@JUMP-01"],
        "PE-05 Credential dumping": lambda v: v == ["JUMP-01"],
        "EX-01 Large outbound (>100MB)": lambda v: len(v) == 1 and "203.0.113.66" in v[0],
    }
    for name, vals in results.items():
        passed = expect[name](vals)
        ok &= passed
        print(f"[{'PASS' if passed else 'FAIL'}] {name}")
        for v in vals:
            print(f"         {v}")
    print("\nAll detections behave as expected." if ok else "\nSome detections did not match the ground truth.")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
