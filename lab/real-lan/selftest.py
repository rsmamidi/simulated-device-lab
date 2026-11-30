#!/usr/bin/env python3
"""selftest.py - check every running HNS Device Lab device (used by selftest-real-lan.sh).

  python3 selftest.py plan LABDIR > plan.json   (on the VM: what to expect from each device)
  python3 selftest.py run plan.json [out.json]  (inside the probe container on the LAN)

Checks per device: has an IP, answers ping, its expected TCP ports are open, its mDNS name
resolves to its IP, and (for CVE devices) the banner port answers.
"""
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time


def sh(cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout.strip()


def expected_ports(src):
    ports = set()
    if "service ssh start" in src:
        ports.add(22)
    ports.update(int(p) for p in re.findall(r"http\.server (\d+)", src))
    ports.update(int(p) for p in re.findall(r"bsrv\.py (\d+)", src))
    ports.update(int(p) for p in re.findall(r"banner\.py (\d+)", src))
    if "sshbanner.py" in src:
        ports.add(22)
    for group in re.findall(r"tcpstub\.py ([\d ]+)", src):
        ports.update(int(p) for p in group.split())
    return sorted(ports)


def probe_tcp_ports(src):
    """TCP ports of the '# probe:' lines (probes.py), for devices started with probes."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import probes
    out = set()
    for spec in re.findall(r"(?m)^# probe: (.+?)\r?$", src):
        try:
            kind, cfg = probes.parse_spec(spec)
        except ValueError:
            continue
        out.update(port for proto, port in probes.probe_ports(kind, cfg) if proto == "tcp")
    return sorted(out)


def mdns_label(src, name):
    m = re.search(r'send host-name \\?"([^"\\]+)', src)
    hn = m.group(1) if m else name
    return re.sub(r"[^A-Za-z0-9-]", "-", hn).strip("-")[:63] or "device"


def plan(lab):
    here = os.path.join(lab, "real-lan")
    profile = {}
    try:
        for ln in open(os.path.join(here, "cve-profile.conf"), encoding="utf-8"):
            p = ln.split(None, 4)
            if len(p) == 5 and not ln.lstrip().startswith("#"):
                profile[p[0]] = int(p[2])
    except OSError:
        pass
    out = []
    for name in sh(["docker", "ps", "--filter", "label=hnslab=1", "--format", "{{.Names}}"]).split():
        f = os.path.join(lab, name + ".startup")
        src = open(f, encoding="utf-8").read() if os.path.exists(f) else ""
        ip = sh(["docker", "exec", name, "sh", "-c",
                 "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1"])
        cve = sh(["docker", "inspect", "-f", '{{index .Config.Labels "hnslab.cve"}}', name])
        cvep = sh(["docker", "inspect", "-f", '{{index .Config.Labels "hnslab.cveprofile"}}', name]) == "1"
        ports = expected_ports(src)
        if sh(["docker", "inspect", "-f", '{{index .Config.Labels "hnslab.probes"}}', name]) == "1":
            ports = sorted(set(ports) | set(probe_tcp_ports(src)))
        if cvep and name in profile:
            ports = sorted(set(ports) | {profile[name]})
        out.append({"name": name, "ip": ip, "mdns": mdns_label(src, name), "ports": ports, "cve": cve})
    json.dump(sorted(out, key=lambda d: d["name"]), sys.stdout)


def ping(ip):
    return subprocess.run(["ping", "-c", "1", "-W", "2", ip], capture_output=True).returncode == 0


def tcp_open(ip, port):
    try:
        socket.create_connection((ip, port), 3).close()
        return True
    except OSError:
        return False


def skip_name(d, off):
    while d[off]:
        if d[off] & 0xC0 == 0xC0:
            return off + 2
        off += 1 + d[off]
    return off + 1


def a_record(d):
    """First A record in a DNS reply (answers may be followed by NSEC etc., as real mDNS does)."""
    try:
        qd, an, ns, ar = struct.unpack("!HHHH", d[4:12])
        off = 12
        for _ in range(qd):
            off = skip_name(d, off) + 4
        for _ in range(an + ns + ar):
            off = skip_name(d, off)
            rtype, _c, _t, rdlen = struct.unpack("!HHIH", d[off: off + 10])
            if rtype == 1 and rdlen == 4:
                return socket.inet_ntoa(d[off + 10: off + 14])
            off += 10 + rdlen
    except (IndexError, struct.error):
        pass
    return None


def mdns_lookup(name, my_ip):
    q = struct.pack("!HHHHHH", 0x4853, 0, 1, 0, 0, 0) + \
        b"".join(bytes([len(p)]) + p.encode() for p in (name + ".local").split(".")) + b"\0" + \
        struct.pack("!HH", 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(my_ip))
    try:
        s.sendto(q, ("224.0.0.251", 5353))
        end = time.time() + 2
        while time.time() < end:
            d, _ = s.recvfrom(9000)
            if len(d) >= 12 and struct.unpack("!H", d[:2])[0] == 0x4853:
                ip = a_record(d)
                if ip:
                    return ip
    except OSError:
        return None
    finally:
        s.close()
    return None


def run(planfile, outfile=None):
    devs = json.load(open(planfile))
    my_ip = sh(["sh", "-c", "ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1"])
    print("probe IP %s, checking %d devices\n" % (my_ip, len(devs)))
    print("%-22s %-15s %-4s %-5s %-18s %s" % ("DEVICE", "IP", "PING", "MDNS", "PORTS", "RESULT"))
    failed = 0
    results = []
    for d in devs:
        problems = []
        if not d["ip"]:
            problems.append("no IP")
            ok_ping = ok_mdns = False
            port_res = []
        else:
            ok_ping = ping(d["ip"]) or ping(d["ip"])          # 2nd try covers a cold ARP cache
            port_res = [(p, tcp_open(d["ip"], p)) for p in d["ports"]]
            ok_mdns = mdns_lookup(d["mdns"], my_ip) == d["ip"]
            if not ok_ping:
                problems.append("no ping")
            problems += ["port %d closed" % p for p, ok in port_res if not ok]
            if not ok_mdns:
                problems.append("mDNS %s.local" % d["mdns"])
        nopen = sum(ok for _, ok in port_res)
        failed += bool(problems)
        results.append({"name": d["name"], "ip": d["ip"], "pass": not problems, "problems": problems})
        print("%-22s %-15s %-4s %-5s %-18s %s" % (
            d["name"][:22], d["ip"] or "-", "ok" if ok_ping else "FAIL", "ok" if ok_mdns else "FAIL",
            "%d/%d open" % (nopen, len(port_res)) if port_res else "-",
            "PASS" + (" [%s]" % d["cve"] if d["cve"] else "") if not problems else "FAIL: " + ", ".join(problems)))
    print("\n%d/%d devices passed" % (len(devs) - failed, len(devs)))
    if outfile:
        with open(outfile, "w") as fh:
            json.dump(results, fh)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "plan":
        plan(sys.argv[2])
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "run":
        run(sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None)
    else:
        raise SystemExit(__doc__)
