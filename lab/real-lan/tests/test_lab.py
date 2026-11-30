#!/usr/bin/env python3
"""Unit tests for the HNS Device Lab helpers (stdlib unittest; no devices or network needed).

  python3 -m unittest discover -s tests -v      (from the real-lan folder)
"""
import glob
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LAB = os.path.dirname(HERE)
sys.path.insert(0, HERE)

import announce          # noqa: E402
import compare_scan      # noqa: E402
import gen_device_list   # noqa: E402
import probes            # noqa: E402
import selftest          # noqa: E402


def startups():
    return sorted(f[:-8] for f in os.listdir(LAB) if f.endswith(".startup") and f != "router.startup")


class TestLabFiles(unittest.TestCase):
    """Consistency of the device files, lab.conf, scenarios and the CVE profile."""

    def test_every_device_has_unique_unicast_mac(self):
        seen = {}
        for d in startups():
            src = open(os.path.join(LAB, d + ".startup"), encoding="utf-8").read()
            m = re.search(r"ip link set eth0 address ((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})", src)
            self.assertIsNotNone(m, "%s has no MAC" % d)
            mac = m.group(1).lower()
            self.assertFalse(int(mac[:2], 16) & 1, "%s: multicast MAC %s" % (d, mac))
            self.assertNotIn(mac, seen, "%s and %s share MAC %s" % (d, seen.get(mac), mac))
            seen[mac] = d

    def test_every_device_is_in_lab_conf(self):
        conf = open(os.path.join(LAB, "lab.conf"), encoding="utf-8").read()
        for d in startups():
            self.assertRegex(conf, r"(?m)^%s\[0\]=" % re.escape(d), "%s missing from lab.conf" % d)

    def test_no_personal_names_left(self):
        for d in startups():
            src = open(os.path.join(LAB, d + ".startup"), encoding="utf-8").read()
            self.assertNotRegex(src, r"(?i)suresh|moinz|moin's|shp's|shpe2e|testuser-shg|SHGW_", d)

    def test_scenarios_reference_existing_devices(self):
        names = set(startups())
        sdir = os.path.join(HERE, "scenarios")
        files = [f for f in os.listdir(sdir) if f.endswith(".list")]
        self.assertGreaterEqual(len(files), 6)
        for f in files:
            lines = open(os.path.join(sdir, f), encoding="utf-8").read().splitlines()
            self.assertTrue(lines[0].startswith("# description: "), f)
            for d in (ln.strip() for ln in lines if ln.strip() and not ln.startswith("#")):
                self.assertIn(d, names, "%s: unknown device %s" % (f, d))

    def test_cve_profile_entries_are_valid(self):
        names = set(startups())
        for ln in open(os.path.join(HERE, "cve-profile.conf"), encoding="utf-8"):
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            dev, proto, port, cve, banner = ln.split(None, 4)
            self.assertIn(dev, names)
            self.assertIn(proto, ("http", "ssh", "upnp"))
            self.assertTrue(1 <= int(port) <= 65535)
            self.assertRegex(cve, r"^CVE-\d{4}-\d{4,}$")
            self.assertTrue(banner.strip())

    def test_probe_lines_parse_and_ports_are_free(self):
        """'# probe:' lines parse, and no probe takes a port a real listener or the CVE banner uses."""
        cve_port = {}
        for ln in open(os.path.join(HERE, "cve-profile.conf"), encoding="utf-8"):
            if ln.strip() and not ln.lstrip().startswith("#"):
                p = ln.split(None, 4)
                cve_port[p[0]] = int(p[2])
        for d in startups():
            src = open(os.path.join(LAB, d + ".startup"), encoding="utf-8").read()
            real = set()      # real listeners (tcpstub ports are fine: the probe replaces the stub)
            for rx in (r"http\.server (\d+)", r"bsrv\.py (\d+)", r"banner\.py (?:\w+ )?(\d+)"):
                real.update(int(p) for p in re.findall(rx, src))
            if "service ssh start" in src or "sshbanner.py" in src:
                real.add(22)
            if d in cve_port:
                real.add(cve_port[d])
            seen = set()
            for spec in re.findall(r"(?m)^# probe: (.+?)\r?$", src):
                kind, cfg = probes.parse_spec(spec)
                for proto, port in probes.probe_ports(kind, cfg):
                    self.assertTrue(1 <= port <= 65535, "%s: %s" % (d, spec))
                    self.assertNotIn((proto, port), seen, "%s: two probes on %s/%d" % (d, proto, port))
                    seen.add((proto, port))
                    if proto == "tcp":
                        self.assertNotIn(port, real, "%s: probe %s on tcp/%d, already served" % (d, kind, port))
            cns = {re.search(r"(?:^| |;)cn=([^;]*)", s).group(1)
                   for s in re.findall(r"(?m)^# probe: (.+)$", src) if re.search(r"(?:^| |;)cn=", s)}
            self.assertLessEqual(len(cns), 1, "%s: one certificate per device, but cn= differs: %s" % (d, cns))

    def test_cve_profile_banners_match_dashboard_rules(self):
        src = open(os.path.join(LAB, "gen_dashboard.py"), encoding="utf-8").read()
        i = src.index("CVE_RULES=[")
        ns = {}
        exec(src[i:src.index("]\n", i) + 1], ns)
        for ln in open(os.path.join(HERE, "cve-profile.conf"), encoding="utf-8"):
            if ln.strip() and not ln.lstrip().startswith("#"):
                _, _, _, cve, banner = ln.split(None, 4)
                hits = [c for rx, c, _ in ns["CVE_RULES"] if re.search(rx, banner.strip())]
                self.assertIn(cve, hits, "banner %r should map to %s" % (banner.strip(), cve))

    def test_cve_profile_upnp_entries_have_description(self):
        for ln in open(os.path.join(HERE, "cve-profile.conf"), encoding="utf-8"):
            p = ln.split(None, 4)
            if len(p) == 5 and not ln.lstrip().startswith("#") and p[1] == "upnp":
                xmls = glob.glob(os.path.join(HERE, "cve-upnp", p[0], "*.xml"))
                self.assertEqual(len(xmls), 1, "%s: want one cve-upnp/%s/*.xml" % (p[0], p[0]))
                xml = open(xmls[0], encoding="utf-8").read()
                for tag in ("deviceType", "manufacturer", "modelName", "modelNumber", "UDN"):
                    self.assertIn("<%s>" % tag, xml, "%s: no <%s>" % (xmls[0], tag))
                self.assertGreater(len(announce.ssdp_targets("uuid:x", xml)), 2)


class TestAnnounce(unittest.TestCase):
    def test_parse_service(self):
        self.assertEqual(announce.parse_service("_dyson_mqtt._tcp 1883"),
                         ("_dyson_mqtt._tcp", 1883, [], None))
        t, port, txt, inst = announce.parse_service("_ipp._tcp 631 ty=HP OfficeJet;rp=ipp/print")
        self.assertEqual((txt, inst), (["ty=HP OfficeJet", "rp=ipp/print"], None))
        t, port, txt, inst = announce.parse_service('_raop._tcp 7000 "{MAC}@Living Room" am=AppleTV14,1')
        self.assertEqual((inst, txt), ("{MAC}@Living Room", ["am=AppleTV14,1"]))
        svc = announce.fill_mac((t, port, txt + ["deviceid={mac}"], inst), "AA:BB:CC:00:11:22")
        self.assertEqual(svc[3], "AABBCC001122@Living Room")
        self.assertEqual(svc[2][-1], "deviceid=AA:BB:CC:00:11:22")
        self.assertEqual(announce.split_model('Mac16,12 "MacBook Air"'), ("Mac16,12", "MacBook Air"))
        self.assertEqual(announce.split_model("iPhone16,1"), ("iPhone16,1", None))
        for bad in ("not-a-service 80", '_x._tcp 1 "a.b" k=v'):
            with self.assertRaises(Exception):
                announce.parse_service(bad)

    def test_records_like_a_real_responder(self):
        recs = announce.build_records("iPhone", "192.168.0.9", None,
                                      [("_companion-link._tcp", 49152, ["rpVr=600.1"], "iPhone 16")])
        names = {(r.name, r.rtype) for r in recs}
        self.assertIn(("9.0.168.192.in-addr.arpa", announce.T_PTR), names)      # reverse lookup
        self.assertIn(("iPhone.local", announce.T_NSEC), names)                # "no AAAA"
        self.assertIn(("iPhone 16._companion-link._tcp.local", announce.T_SRV), names)
        nsec = [r for r in recs if r.rtype == announce.T_NSEC and r.name == "iPhone.local"][0]
        self.assertEqual(nsec.rdata[-3:], bytes([0, 1, 0x40]))                 # bitmap: A only
        probe = announce.probe_packet(recs, qu=True)
        qd, an, ns = struct.unpack("!HHH", probe[4:10])
        self.assertEqual((an, ns > 0), (0, True))                              # questions + authority
        self.assertEqual(qd, len({r.name for r in recs if r.unique and r.rtype != announce.T_NSEC}))

    def test_known_answer_suppression(self):
        recs = announce.build_records("Hue", "192.168.0.7", None, [("_hap._tcp", 8080, [], "Hue Bridge")])
        ptr = [r for r in recs if r.name == "_hap._tcp.local"][0]
        wire = ptr.wire()
        known = announce.known_answers(wire, 0, 1)
        self.assertTrue(announce.suppressed(ptr, known))
        stale = wire[:-len(ptr.rdata) - 6] + struct.pack("!I", 60) + wire[-len(ptr.rdata) - 2:]
        self.assertFalse(announce.suppressed(ptr, announce.known_answers(stale, 0, 1)))

    def test_dns_name_roundtrip(self):
        wire = announce.dns_name("iPhone-15-Pro.local")
        name, end = announce.read_name(wire, 0)
        self.assertEqual(name, "iphone-15-pro.local")
        self.assertEqual(end, len(wire))

    def test_answer_packet_has_a_record(self):
        recs = announce.build_records("Test", "192.168.0.9", "iPhone16,1", [("_http._tcp", 80, [])])
        pkt = announce.packet(recs)
        self.assertEqual(struct.unpack("!H", pkt[6:8])[0], len(recs))
        self.assertIn(bytes([192, 168, 0, 9]), pkt)

    def test_ssdp_targets_from_description(self):
        xml = ("<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>"
               "<serviceList><service><serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1"
               "</serviceType></service></serviceList><deviceList><device><deviceType>"
               "urn:schemas-upnp-org:device:WANDevice:1</deviceType></device></deviceList>"
               "<serviceType>urn:schemas-upnp-org:service:Layer3Forwarding:1</serviceType></device>")
        self.assertEqual(announce.ssdp_targets("uuid:x", xml), [
            "upnp:rootdevice", "uuid:x",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:service:Layer3Forwarding:1",
            "urn:schemas-upnp-org:device:WANDevice:1"])
        self.assertEqual(announce.ssdp_targets("uuid:x"), ["upnp:rootdevice", "uuid:x"])

    def test_cve_upnp_descriptions(self):
        """CVE mocks with a '# upnp:' line write that description XML with model + version."""
        for f in sorted(glob.glob(os.path.join(LAB, "*.startup"))):
            src = open(f, encoding="utf-8").read()
            m = re.search(r"^# upnp: (\d+) (\S+) (\S+)", src, re.M)
            if not m or not re.search(r"CVE-\d{4}-\d+", "\n".join(src.splitlines()[:4])):
                continue
            body = re.search(r"cat > %s <<'(\w+)'\n(.*?)\n\1\n" % re.escape(m.group(3)), src, re.S)
            self.assertIsNotNone(body, "%s: %s not written" % (os.path.basename(f), m.group(3)))
            xml = body.group(2)
            for tag in ("deviceType", "manufacturer", "modelName", "modelNumber", "UDN"):
                self.assertIn("<%s>" % tag, xml, "%s: no <%s>" % (os.path.basename(f), tag))
            self.assertRegex(src, r"bsrv\.py %s " % m.group(1),
                             "%s: nothing serves port %s" % (os.path.basename(f), m.group(1)))


class TestSelftestPlan(unittest.TestCase):
    def test_mdns_reply_with_nsec_after_a(self):
        recs = announce.build_records("DS218", "192.168.0.147", None, [])
        a = [r for r in recs if r.rtype == announce.T_A]
        nsec = [r for r in recs if r.rtype == announce.T_NSEC]
        q = announce.dns_name("DS218.local") + struct.pack("!HH", 1, 1)
        pkt = announce.packet(a, nsec, 0x4853, q, 1, legacy=True)
        self.assertEqual(selftest.a_record(pkt), "192.168.0.147")
        self.assertIsNone(selftest.a_record(pkt[:20]))

    def test_expected_ports(self):
        src = ("service ssh start\ncd /x && python3 -m http.server 8647 &\n"
               "python3 /root/bsrv.py 80 \"X\" /y &\npython3 /root/tcpstub.py 631 9100 &\n")
        self.assertEqual(selftest.expected_ports(src), [22, 80, 631, 8647, 9100])

    def test_mdns_label(self):
        self.assertEqual(selftest.mdns_label('send host-name "Philips_InSight-Baby room";', "x"),
                         "Philips-InSight-Baby-room")
        self.assertEqual(selftest.mdns_label("", "dev1"), "dev1")


class TestCompareScan(unittest.TestCase):
    INV = {"devices": [
        {"name": "iphone15pro", "hostname": "iPhone-15-Pro", "ip": "192.168.0.10", "mac": "3c:22:fb:e2:c1:0c", "cve": ""},
        {"name": "wvc80n", "hostname": "MyCamera", "ip": "192.168.0.11", "mac": "00:25:9c:7e:7c:5f", "cve": "CVE-2021-35395"},
        {"name": "daikinac", "hostname": "DaikinAP12345", "ip": "192.168.0.12", "mac": "02:db:4f:d7:6b:56", "cve": ""}]}
    NMAP = """<?xml version="1.0"?><nmaprun>
<host><status state="up"/><address addr="192.168.0.10" addrtype="ipv4"/>
 <address addr="3C:22:FB:E2:C1:0C" addrtype="mac" vendor="Apple"/>
 <hostnames><hostname name="iPhone-15-Pro.lan"/></hostnames></host>
<host><status state="up"/><address addr="192.168.0.11" addrtype="ipv4"/>
 <ports><port><service product="Boa" version="0.94.14rc21"/><script id="vulners" output="CVE-2021-35395 9.8"/></port></ports></host>
<host><status state="up"/><address addr="192.168.0.99" addrtype="ipv4"/></host>
</nmaprun>"""

    def run_compare(self, scan_text, suffix):
        d = tempfile.mkdtemp()
        inv, scan, rep = (os.path.join(d, n) for n in ("inv.json", "scan" + suffix, "r.md"))
        json.dump(self.INV, open(inv, "w"))
        open(scan, "w").write(scan_text)
        out = subprocess.run([sys.executable, os.path.join(HERE, "compare_scan.py"), inv, scan, "--report", rep],
                             capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr)
        return out.stdout, open(rep).read()

    def test_nmap_xml(self):
        out, rep = self.run_compare(self.NMAP, ".xml")
        self.assertIn("Lab devices found        : 2/3", out)
        self.assertIn("with a matching name   : 1/3", out)
        self.assertIn("CVE devices flagged      : 1/1", out)
        self.assertIn("Other (non-lab) hosts    : 1", out)
        self.assertIn("Not found: daikinac", out)
        self.assertIn("| wvc80n | MyCamera | 192.168.0.11 | yes |", rep)

    def test_fing_style_csv(self):
        csv_text = "Name,IP Address,MAC Address,Vendor\nDaikinAP12345,192.168.0.12,02-DB-4F-D7-6B-56,\n"
        out, _ = self.run_compare(csv_text, ".csv")
        self.assertIn("Lab devices found        : 1/3", out)
        self.assertIn("with a matching name   : 1/3", out)

    def test_mac_normalisation(self):
        self.assertEqual(compare_scan.norm_mac("02-DB-4F-D7-6B-56"), "02:db:4f:d7:6b:56")
        self.assertEqual(compare_scan.norm_mac("bad"), "")


class TestDeviceList(unittest.TestCase):
    def test_services_summary(self):
        s = gen_device_list.services('service ssh start\n# mdns-model: iPhone16,1\npython3 /root/tcpstub.py 62078 &\n')
        self.assertIn("SSH:22", s)
        self.assertIn("TCP:62078", s)
        self.assertIn("model `iPhone16,1`", s)


if __name__ == "__main__":
    unittest.main()
