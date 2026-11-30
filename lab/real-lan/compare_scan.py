#!/usr/bin/env python3
"""compare_scan.py - score a network scanner's results against the lab's ground truth.

  python3 compare_scan.py INVENTORY.json SCAN [--report report.md]

INVENTORY.json  from export-inventory.sh (what is really running)
SCAN            nmap XML (nmap -oX scan.xml ...) or a CSV export (e.g. Fing). CSV columns are
                matched by name: ip / ip address, mac / mac address, name / hostname / device.

Per lab device it reports whether the scanner
  found it     (same IP or MAC),
  named it     (scanner's name contains the device hostname, or vice versa; case-insensitive),
  flagged CVE  (only for CVE devices: the expected CVE id appears in the scanner output).
Hosts the scanner found that aren't lab devices are listed separately (your real devices).
Stdlib only.
"""
import argparse
import csv
import json
import re
import sys
import xml.etree.ElementTree as ET


def norm_mac(m):
    m = re.sub(r"[^0-9a-f]", "", (m or "").lower())
    return ":".join(m[i:i + 2] for i in range(0, 12, 2)) if len(m) == 12 else ""


def load_nmap(path):
    hosts = []
    for h in ET.parse(path).getroot().iter("host"):
        st = h.find("status")
        if st is not None and st.get("state") != "up":
            continue
        ip = mac = vendor = ""
        for a in h.findall("address"):
            if a.get("addrtype") == "ipv4":
                ip = a.get("addr", "")
            elif a.get("addrtype") == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        names = [n.get("name", "") for n in h.iter("hostname")]
        text = " ".join(filter(None, [s.get("output", "") for s in h.iter("script")] +
                        [p.get("product", "") + " " + p.get("version", "") for p in h.iter("service")]))
        hosts.append({"ip": ip, "mac": norm_mac(mac), "name": " ".join(names).strip(),
                      "vendor": vendor, "text": text})
    return hosts


def load_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        sample = fh.read(4096)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        except csv.Error:
            dialect = csv.excel
        rows = list(csv.DictReader(fh, dialect=dialect))

    def pick(row, *keys):
        for k, v in row.items():
            if k and k.strip().lower() in keys:
                return (v or "").strip()
        return ""
    return [{"ip": pick(r, "ip", "ip address", "ipv4", "address"),
             "mac": norm_mac(pick(r, "mac", "mac address", "hardware address")),
             "name": pick(r, "name", "hostname", "device", "device name"),
             "vendor": " ".join(filter(None, [pick(r, "vendor", "brand", "make"), pick(r, "model", "type")])),
             "text": " ".join(v or "" for v in r.values())} for r in rows]


def same_name(a, b):
    a, b = re.sub(r"[^a-z0-9]", "", a.lower()), re.sub(r"[^a-z0-9]", "", b.lower())
    return bool(a and b) and (a in b or b in a)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("inventory")
    ap.add_argument("scan")
    ap.add_argument("--report", help="also write a Markdown report")
    a = ap.parse_args()

    inv = json.load(open(a.inventory))["devices"]
    try:
        scan = load_nmap(a.scan)
        kind = "nmap XML"
    except ET.ParseError:
        scan = load_csv(a.scan)
        kind = "CSV"
    by_ip = {h["ip"]: h for h in scan if h["ip"]}
    by_mac = {h["mac"]: h for h in scan if h["mac"]}

    rows, used = [], set()
    for d in inv:
        h = by_ip.get(d["ip"]) or by_mac.get(norm_mac(d["mac"]))
        found = h is not None
        if found:
            used.add(id(h))
        named = found and (same_name(d["hostname"], h["name"]) or same_name(d["name"], h["name"]))
        cve_ok = None
        if d["cve"]:
            cve_ok = found and d["cve"] in h["text"]
        rows.append((d, h, found, named, cve_ok))
    extra = [h for h in scan if id(h) not in used]

    n = len(rows)
    nf = sum(r[2] for r in rows)
    nn = sum(bool(r[3]) for r in rows)
    nv = sum(bool(r[1] and r[1].get("vendor")) for r in rows)
    cves = [r for r in rows if r[4] is not None]
    nc = sum(bool(r[4]) for r in cves)
    pct = lambda x, y: "%d/%d (%.0f%%)" % (x, y, 100.0 * x / y) if y else "0/0"
    lines = ["# Scan comparison", "",
             "Scanner file: `%s` (%s), %d hosts. Ground truth: %d lab devices." % (a.scan, kind, len(scan), n), "",
             "| Metric | Result |", "|---|---|",
             "| Lab devices found | %s |" % pct(nf, n),
             "| ... with a matching name | %s |" % pct(nn, n),
             "| ... with a vendor | %s |" % pct(nv, n),
             "| CVE devices flagged with the right CVE | %s |" % pct(nc, len(cves)),
             "| Other (non-lab) hosts found | %d |" % len(extra), "",
             "| Device | Hostname | IP | Found | Scanner name | Vendor | Named | CVE |",
             "|---|---|---|---|---|---|---|---|"]
    for d, h, found, named, cve_ok in rows:
        lines.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            d["name"], d["hostname"], d["ip"], "yes" if found else "**no**",
            (h["name"] if h else "")[:40] or "-", (h.get("vendor", "") if h else "")[:30] or "-",
            "yes" if named else "no",
            "-" if cve_ok is None else ("%s yes" % d["cve"] if cve_ok else "%s **missed**" % d["cve"])))
    report = "\n".join(lines) + "\n"

    print("Lab devices found        : %s" % pct(nf, n))
    print("  with a matching name   : %s" % pct(nn, n))
    print("  with a vendor          : %s" % pct(nv, n))
    print("CVE devices flagged      : %s" % pct(nc, len(cves)))
    print("Other (non-lab) hosts    : %d" % len(extra))
    missed = [r[0]["name"] for r in rows if not r[2]]
    if missed:
        print("Not found: " + ", ".join(missed[:20]) + (" ..." if len(missed) > 20 else ""))
    if a.report:
        open(a.report, "w", encoding="utf-8").write(report)
        print("report: " + a.report)


if __name__ == "__main__":
    sys.exit(main())
