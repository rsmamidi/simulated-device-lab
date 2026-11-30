#!/usr/bin/env python3
"""Unit tests for probes.py (stdlib unittest; no root, no devices, loopback sockets only).

  python3 -m unittest discover -s tests -p 'test_probes.py' -v      (from the real-lan folder)
"""
import os
import random
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import xml.etree.ElementTree as ET

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)

import probes            # noqa: E402

MAC = "02:42:ac:11:00:2a"
IP = "192.168.0.77"

# ---------------------------------------------------------------- independent BER helpers (test side)
SYS = "1.3.6.1.2.1.1."
SYSDESCR, SYSOBJID, SYSUPTIME, SYSNAME = SYS + "1.0", SYS + "2.0", SYS + "3.0", SYS + "5.0"
IFPHYS = "1.3.6.1.2.1.2.2.1.6.1"


def b_len(n):
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def b_tlv(tag, data):
    return bytes([tag]) + b_len(len(data)) + data


def b_int(v):
    return b_tlv(0x02, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))


def b_oid(oid):
    arcs = [int(x) for x in oid.split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        grp = [a & 0x7F]
        a >>= 7
        while a:
            grp.insert(0, 0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(grp)
    return b_tlv(0x06, bytes(out))


def d_tlv(buf, off=0):
    tag, n = buf[off], buf[off + 1]
    off += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off:off + k], "big")
        off += k
    assert off + n <= len(buf), "TLV overruns buffer"
    return tag, buf[off:off + n], off + n


def d_seq(buf):
    out, o = [], 0
    while o < len(buf):
        tag, val, o = d_tlv(buf, o)
        out.append((tag, val))
    return out


def d_oid(b):
    arcs, v = [b[0] // 40, b[0] % 40], 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(v)
            v = 0
    return ".".join(map(str, arcs))


def snmp_req(oids, version=1, community="public", pdu=0xA0, rid=0x1234, f1=0, f2=0):
    vbs = b"".join(b_tlv(0x30, b_oid(o) + b"\x05\x00") for o in oids)
    p = b_tlv(pdu, b_int(rid) + b_int(f1) + b_int(f2) + b_tlv(0x30, vbs))
    return b_tlv(0x30, b_int(version) + b_tlv(0x04, community.encode()) + p)


def snmp_dec(pkt):
    """-> dict(version, community, rid, err, eidx, vbs=[(oid, tag, value)])"""
    tag, msg, end = d_tlv(pkt)
    assert tag == 0x30 and end == len(pkt)
    (t1, ver), (t2, comm), (t3, pdu) = d_seq(msg)
    assert (t1, t2, t3) == (0x02, 0x04, 0xA2), (t1, t2, t3)
    (_, rid), (_, err), (_, eidx), (tv, vbl) = d_seq(pdu)
    assert tv == 0x30
    vbs = []
    for tvb, vb in d_seq(vbl):
        assert tvb == 0x30
        (to, oid), (tval, val) = d_seq(vb)
        assert to == 0x06
        vbs.append((d_oid(oid), tval, val))
    return dict(version=int.from_bytes(ver, "big"), community=comm.decode(),
                rid=int.from_bytes(rid, "big", signed=True), err=int.from_bytes(err, "big"),
                eidx=int.from_bytes(eidx, "big"), vbs=vbs)


SNMP_CFG = {"community": "public", "sysDescr": "HP ETHERNET MULTI-ENVIRONMENT", "sysName": "NPI1A2B3C",
            "sysObjectID": "1.3.6.1.4.1.11.2.3.9.1", "1.3.6.1.2.1.25.3.2.1.3.1": "HP OfficeJet Pro 9010"}
ALL_OIDS = sorted([SYS + "%d.0" % i for i in range(1, 8)] + ["1.3.6.1.2.1.2.1.0"]
                  + ["1.3.6.1.2.1.2.2.1.%d.1" % i for i in (1, 2, 3, 6)] + ["1.3.6.1.2.1.25.3.2.1.3.1"],
                  key=lambda o: tuple(map(int, o.split("."))))


class TestParseSpec(unittest.TestCase):
    def test_kinds(self):
        for kind in ("snmp", "pjl", "ipp", "rtsp", "mqtt", "tls", "http", "wsd", "onvif", "netbios"):
            self.assertEqual(probes.parse_spec(kind), (kind, {}))
            self.assertEqual(probes.parse_spec(kind + " port=1234")[1], {"port": "1234"})

    def test_key_values_and_escape(self):
        k, cfg = probes.parse_spec(r" snmp community=priv;sysDescr=a\;b;  sysName = X=Y ;; ")
        self.assertEqual(k, "snmp")
        self.assertEqual(cfg, {"community": "priv", "sysDescr": "a;b", "sysName": " X=Y"})

    def test_errors(self):
        with self.assertRaises(ValueError):
            probes.parse_spec("telnet port=23")
        with self.assertRaises(ValueError):
            probes.parse_spec("snmp community")
        with self.assertRaises(ValueError):
            probes.parse_spec("")
        self.assertEqual(probes.parse_spec("http\tport=81"), ("http", {"port": "81"}))

    def test_probe_ports(self):
        exp = {"snmp": ("udp", 161), "pjl": ("tcp", 9100), "ipp": ("tcp", 631), "rtsp": ("tcp", 554),
               "mqtt": ("tcp", 1883), "tls": ("tcp", 443), "http": ("tcp", 80), "wsd": ("udp", 3702),
               "onvif": ("tcp", 80), "netbios": ("udp", 137)}
        for kind, pp in exp.items():
            self.assertEqual(probes.probe_ports(kind, {}), [pp])
        self.assertEqual(probes.probe_ports("http", {"port": "8080"}), [("tcp", 8080)])
        self.assertEqual(probes.probe_ports("netbios", {"llmnr": "1"}), [("udp", 137), ("udp", 5355)])
        self.assertEqual(probes.probe_ports("netbios", {"llmnr": "0"}), [("udp", 137)])

    def test_expand_and_uuid(self):
        self.assertEqual(probes.expand({"x": "http://{ip}/ {mac}"}, IP, MAC), {"x": "http://%s/ %s" % (IP, MAC)})
        self.assertEqual(probes.dev_uuid(MAC, "a"), probes.dev_uuid(MAC, "a"))
        self.assertNotEqual(probes.dev_uuid(MAC, "a"), probes.dev_uuid(MAC, "b"))


class TestSNMP(unittest.TestCase):
    def ask(self, *a, **kw):
        r = probes.snmp_reply(snmp_req(*a, **kw), SNMP_CFG, MAC)
        self.assertIsNotNone(r)
        return snmp_dec(r)

    def test_get_v1_and_v2c(self):
        for ver in (0, 1):
            for rid in (1, 0x12345678, 200, -5):
                d = self.ask([SYSDESCR, SYSNAME, SYSOBJID, IFPHYS], version=ver, rid=rid)
                self.assertEqual((d["version"], d["community"], d["rid"], d["err"]), (ver, "public", rid, 0))
                v = {o: (t, val) for o, t, val in d["vbs"]}
                self.assertEqual([o for o, _, _ in d["vbs"]], [SYSDESCR, SYSNAME, SYSOBJID, IFPHYS])
                self.assertEqual(v[SYSDESCR], (0x04, b"HP ETHERNET MULTI-ENVIRONMENT"))
                self.assertEqual(v[SYSNAME], (0x04, b"NPI1A2B3C"))
                self.assertEqual(v[SYSOBJID][0], 0x06)
                self.assertEqual(d_oid(v[SYSOBJID][1]), "1.3.6.1.4.1.11.2.3.9.1")
                self.assertEqual(v[IFPHYS], (0x04, bytes.fromhex(MAC.replace(":", ""))))

    def test_extra_oid(self):
        d = self.ask(["1.3.6.1.2.1.25.3.2.1.3.1"])
        self.assertEqual(d["vbs"][0][1:], (0x04, b"HP OfficeJet Pro 9010"))

    def test_uptime_timeticks(self):
        d = self.ask([SYSUPTIME])
        oid, tag, val = d["vbs"][0]
        self.assertEqual(tag, 0x43)
        self.assertGreater(int.from_bytes(val, "big", signed=True), 0)

    def test_uptime_high_bit(self):
        old = probes.START
        try:
            probes.START = time.time() - (0x80000000 + 5000) / 100.0   # ~0x80001388 ticks
            d = self.ask([SYSUPTIME])
            _, tag, val = d["vbs"][0]
            ticks = int.from_bytes(val, "big", signed=True)
            self.assertEqual(tag, 0x43)
            self.assertGreaterEqual(ticks, 0x80000000)
            self.assertLess(ticks, 0x80000000 + 10000)
            self.assertEqual(len(val), 5)
            self.assertEqual(val[0], 0)
            probes.START = time.time() - 0x100000005 / 100.0           # wraps at 2^32
            ticks = int.from_bytes(self.ask([SYSUPTIME])["vbs"][0][2], "big", signed=True)
            self.assertTrue(0 <= ticks < 1000, ticks)
        finally:
            probes.START = old

    def test_get_missing(self):
        d = self.ask([SYSDESCR, "1.3.6.1.4.1.9.9.9.0"], version=1)
        self.assertEqual(d["err"], 0)
        self.assertEqual(d["vbs"][1][:2], ("1.3.6.1.4.1.9.9.9.0", 0x80))     # noSuchObject
        d = self.ask([SYSDESCR, "1.3.6.1.4.1.9.9.9.0"], version=0)
        self.assertEqual((d["err"], d["eidx"]), (2, 2))                       # noSuchName

    def walk(self, version):
        cur, seen = "1.3.6.1", []
        for _ in range(100):
            d = self.ask([cur], version=version, pdu=0xA1, rid=len(seen) + 1)
            self.assertEqual(d["rid"], len(seen) + 1)
            oid, tag, _ = d["vbs"][0]
            if version == 1 and tag == 0x82:
                self.assertEqual(oid, cur)
                return seen
            if version == 0 and d["err"]:
                self.assertEqual((d["err"], d["eidx"]), (2, 1))
                return seen
            self.assertEqual(d["err"], 0)
            seen.append(oid)
            cur = oid
        self.fail("walk did not end")

    def test_getnext_walk(self):
        self.assertEqual(self.walk(1), ALL_OIDS)
        self.assertEqual(self.walk(0), ALL_OIDS)

    def test_getnext_from_prefix(self):
        d = self.ask(["1.3.6.1.2.1.1"], pdu=0xA1)
        self.assertEqual(d["vbs"][0][:2], (SYSDESCR, 0x04))

    def test_getbulk(self):
        d = self.ask(["1.3.6.1.2.1.1"], pdu=0xA5, f1=0, f2=5)
        self.assertEqual([o for o, _, _ in d["vbs"]], ALL_OIDS[:5])
        d = self.ask([SYSDESCR, "1.3.6.1.2.1.2.2.1.3.1"], pdu=0xA5, f1=1, f2=3)
        self.assertEqual([o for o, _, _ in d["vbs"]], [SYSOBJID, IFPHYS, "1.3.6.1.2.1.25.3.2.1.3.1",
                                                        "1.3.6.1.2.1.25.3.2.1.3.1"])
        self.assertEqual(d["vbs"][-1][1], 0x82)                                # endOfMibView
        self.assertIsNone(probes.snmp_reply(snmp_req([SYSDESCR], version=0, pdu=0xA5, f2=3), SNMP_CFG, MAC))

    def test_silence(self):
        self.assertIsNone(probes.snmp_reply(snmp_req([SYSDESCR], community="private"), SNMP_CFG, MAC))
        self.assertIsNone(probes.snmp_reply(snmp_req([SYSDESCR], version=3), SNMP_CFG, MAC))
        self.assertIsNone(probes.snmp_reply(snmp_req([SYSDESCR], pdu=0xA3), SNMP_CFG, MAC))   # SET
        for junk in (b"", b"\x30", b"\x30\x05abc", b"GET / HTTP/1.0\r\n\r\n", b"\x02\x01\x00", b"\x30\x84"):
            self.assertIsNone(probes.snmp_reply(junk, SNMP_CFG, MAC), junk)

    def test_fuzz_never_raises(self):
        good = snmp_req([SYSDESCR, SYSNAME])
        for n in range(len(good)):
            probes.snmp_reply(good[:n], SNMP_CFG, MAC)
        rnd = random.Random(1)
        for _ in range(2000):
            pkt = bytearray(good)
            for _ in range(rnd.randint(1, 4)):
                pkt[rnd.randrange(len(pkt))] = rnd.randrange(256)
            r = probes.snmp_reply(bytes(pkt), SNMP_CFG, MAC)
            self.assertTrue(r is None or isinstance(r, bytes))

    def test_long_form_lengths(self):
        descr = "Long sysDescr " + "x" * 300
        cfg = dict(SNMP_CFG, sysDescr=descr)
        r = probes.snmp_reply(snmp_req([SYSDESCR, SYSNAME]), cfg, MAC)
        self.assertIn(b"\x04\x82" + struct.pack(">H", len(descr)) + descr.encode(), r)
        self.assertEqual(r[1], 0x82)                       # outer SEQUENCE long form too
        d = snmp_dec(r)
        self.assertEqual(d["vbs"][0][2], descr.encode())
        self.assertEqual(d["vbs"][1][2], b"NPI1A2B3C")
        cfg = dict(SNMP_CFG, sysDescr="y" * 130)
        self.assertEqual(snmp_dec(probes.snmp_reply(snmp_req([SYSDESCR]), cfg, MAC))["vbs"][0][2], b"y" * 130)

    def test_long_form_request(self):
        req = snmp_req([SYSDESCR] * 12, community="c" * 140)     # request itself uses long-form lengths
        d = snmp_dec(probes.snmp_reply(req, dict(SNMP_CFG, community="c" * 140), MAC))
        self.assertEqual(len(d["vbs"]), 12)


class TestPJL(unittest.TestCase):
    CFG = {"id": "HP LaserJet Pro M404", "firmware": "002.2010A", "serial": "VNB3K12345"}

    def test_info(self):
        r = probes.pjl_reply("@PJL INFO ID\r", self.CFG)
        self.assertEqual(r, b'@PJL INFO ID\r\n"HP LaserJet Pro M404"\r\n\x0c')
        r = probes.pjl_reply("\x1b%-12345X@PJL INFO ID", self.CFG)
        self.assertTrue(r.startswith(b"@PJL INFO ID\r\n\"HP LaserJet"))
        self.assertIn(b"CODE=10001", probes.pjl_reply("@pjl info status", self.CFG))
        r = probes.pjl_reply("@PJL INFO CONFIG", self.CFG)
        self.assertTrue(r.startswith(b"@PJL INFO CONFIG\r\n"))
        for s in (b'MODEL="HP LaserJet Pro M404"', b'FIRMWARE="002.2010A"', b'SERIALNUMBER="VNB3K12345"'):
            self.assertIn(s, r)
        self.assertTrue(r.endswith(b"\x0c"))
        self.assertTrue(probes.pjl_reply("@PJL INFO PRODINFO", self.CFG).startswith(b"@PJL INFO PRODINFO"))
        self.assertTrue(probes.pjl_reply("@PJL INFO VARIABLES", self.CFG).endswith(b"\x0c"))

    def test_non_pjl(self):
        for line in ("", "hello", "%!PS-Adobe-3.0", "@PJL ENTER LANGUAGE=PCL", "\x1b%-12345X"):
            self.assertEqual(probes.pjl_reply(line, self.CFG), b"")


def ipp_parse(r):
    ver, status, rid = r[0:2], struct.unpack(">H", r[2:4])[0], struct.unpack(">I", r[4:8])[0]
    groups, o, cur, last, ended = [], 8, None, None, False
    while o < len(r):
        tag = r[o]
        o += 1
        if tag < 0x10:
            if tag == 0x03:
                ended = True
                break
            cur = (tag, {})
            groups.append(cur)
            continue
        nl = struct.unpack(">H", r[o:o + 2])[0]
        name = r[o + 2:o + 2 + nl].decode()
        o += 2 + nl
        vl = struct.unpack(">H", r[o:o + 2])[0]
        val = r[o + 2:o + 2 + vl]
        o += 2 + vl
        if name:
            last = name
            cur[1][name] = [(tag, val)]
        else:
            cur[1][last].append((tag, val))
    return ver, status, rid, groups, ended, o == len(r)


def ipp_attr_req(tag, name, val):
    return bytes([tag]) + struct.pack(">H", len(name)) + name.encode() + struct.pack(">H", len(val)) + val.encode()


class TestIPP(unittest.TestCase):
    CFG = {"make-model": "HP OfficeJet Pro 9010 series", "firmware": "2406A",
           "device-id": "MFG:HP;MDL:OfficeJet Pro 9010 series;CMD:PCL,PDF;"}

    def test_get_printer_attributes(self):
        req = (b"\x02\x00\x00\x0b" + struct.pack(">I", 0xCAFE01) + b"\x01"
               + ipp_attr_req(0x47, "attributes-charset", "utf-8")
               + ipp_attr_req(0x48, "attributes-natural-language", "en")
               + ipp_attr_req(0x45, "printer-uri", "ipp://%s/ipp/print" % IP) + b"\x03")
        ver, status, rid, groups, ended, at_end = ipp_parse(probes.ipp_reply(req, self.CFG, IP, MAC))
        self.assertEqual((ver, status, rid), (b"\x02\x00", 0, 0xCAFE01))
        self.assertTrue(ended and at_end)
        self.assertEqual([g[0] for g in groups], [0x01, 0x04])
        op, pr = groups[0][1], groups[1][1]
        self.assertEqual(op["attributes-charset"], [(0x47, b"utf-8")])
        self.assertEqual(pr["printer-make-and-model"], [(0x41, b"HP OfficeJet Pro 9010 series")])
        self.assertEqual(pr["printer-device-id"][0][1], self.CFG["device-id"].encode())
        self.assertEqual(pr["printer-firmware-string-version"][0][1], b"2406A")
        self.assertIn(IP.encode(), pr["printer-uri-supported"][0][1])
        self.assertEqual(pr["ipp-versions-supported"], [(0x44, b"1.1"), (0x44, b"2.0")])
        ops = [struct.unpack(">I", v)[0] for _, v in pr["operations-supported"]]
        self.assertIn(0x0B, ops)
        self.assertEqual(len(pr["document-format-supported"]), 3)
        self.assertTrue(pr["printer-uuid"][0][1].startswith(b"urn:uuid:"))
        self.assertEqual(pr["printer-uuid"], ipp_parse(probes.ipp_reply(req, self.CFG, IP, MAC))[3][1][1]["printer-uuid"])

    def test_optional_attrs_and_short(self):
        pr = ipp_parse(probes.ipp_reply(b"\x01\x01\x00\x0b\x00\x00\x00\x01\x03", {"make-model": "X"}, IP, MAC))[3][1][1]
        self.assertNotIn("printer-device-id", pr)
        self.assertNotIn("printer-firmware-string-version", pr)
        self.assertIsNone(probes.ipp_reply(b"\x02\x00", self.CFG, IP, MAC))


class TestRTSP(unittest.TestCase):
    CFG = {"server": "Hikvision-Webs", "realm": "IP Camera(C1234)"}

    def test_options(self):
        r = probes.rtsp_reply(b"OPTIONS rtsp://%s:554/ RTSP/1.0\r\nCSeq: 42\r\nUser-Agent: test" % IP.encode(),
                              self.CFG).decode()
        self.assertTrue(r.startswith("RTSP/1.0 200 OK\r\n"))
        self.assertIn("\r\nCSeq: 42\r\n", "\r\n" + r)
        self.assertIn("Public: OPTIONS, DESCRIBE", r)
        self.assertIn("Server: Hikvision-Webs\r\n", r)
        self.assertTrue(r.endswith("\r\n\r\n"))

    def test_describe_digest_and_basic(self):
        r = probes.rtsp_reply(b"DESCRIBE rtsp://x/ RTSP/1.0\r\ncseq: 3", self.CFG).decode()
        self.assertTrue(r.startswith("RTSP/1.0 401 Unauthorized"))
        self.assertIn("CSeq: 3\r\n", r)
        self.assertRegex(r, r'WWW-Authenticate: Digest realm="IP Camera\(C1234\)", nonce="[0-9a-f]{32}"')
        r = probes.rtsp_reply(b"DESCRIBE rtsp://x/ RTSP/1.0\r\nCSeq: 4", dict(self.CFG, auth="basic")).decode()
        self.assertIn('WWW-Authenticate: Basic realm="IP Camera(C1234)"', r)

    def test_bad(self):
        for req in (b"GET / HTTP/1.1", b"", b"\x16\x03\x01junk", b"OPTIONS"):
            self.assertTrue(probes.rtsp_reply(req, self.CFG).startswith(b"RTSP/1.0 400"), req)


def mqtt_connect(level, name=b"MQTT"):
    var = struct.pack(">H", len(name)) + name + bytes([level, 0x02]) + struct.pack(">H", 60)
    if level == 5:
        var += b"\x00"
    payload = struct.pack(">H", 4) + b"scan"
    body = var + payload
    return b"\x10" + bytes([len(body)]) + body


class TestMQTT(unittest.TestCase):
    def test_connack(self):
        self.assertEqual(probes.mqtt_reply(mqtt_connect(4)), b"\x20\x02\x00\x05")
        self.assertEqual(probes.mqtt_reply(mqtt_connect(3, b"MQIsdp")), b"\x20\x02\x00\x05")
        self.assertEqual(probes.mqtt_reply(mqtt_connect(5)), b"\x20\x03\x00\x87\x00")
        big = mqtt_connect(5)
        body = big[2:] + b"\x00" * 200                      # remaining length needs 2 varint bytes
        n = len(body)
        self.assertEqual(probes.mqtt_reply(b"\x10" + bytes([0x80 | (n & 0x7F), n >> 7]) + body),
                         b"\x20\x03\x00\x87\x00")

    def test_non_connect(self):
        for d in (b"", None, b"\x30\x02\x00\x00", b"\xc0\x00", b"GET / HTTP/1.1\r\n"):
            self.assertIsNone(probes.mqtt_reply(d))


class TestHTTP(unittest.TestCase):
    @staticmethod
    def split(r):
        head, _, body = r.partition(b"\r\n\r\n")
        lines = head.decode().split("\r\n")
        hdr = dict(l.split(": ", 1) for l in lines[1:])
        return lines[0], hdr, body

    def test_200(self):
        st, hdr, body = self.split(probes.http_response({"server": "lighttpd/1.4.35", "title": "Router Login"}))
        self.assertEqual(st, "HTTP/1.1 200 OK")
        self.assertEqual(hdr["Server"], "lighttpd/1.4.35")
        self.assertIn(b"<title>Router Login</title>", body)
        self.assertEqual(int(hdr["Content-Length"]), len(body))

    def test_301(self):
        st, hdr, body = self.split(probes.http_response({"status": "301", "location": "https://%s/" % IP}))
        self.assertEqual(st, "HTTP/1.1 301 Moved Permanently")
        self.assertEqual(hdr["Location"], "https://%s/" % IP)
        self.assertEqual((body, hdr["Content-Length"]), (b"", "0"))
        self.assertNotIn("Server", hdr)

    def test_401_and_extra_headers(self):
        st, hdr, _ = self.split(probes.http_response({"status": "401", "realm": "NETGEAR R7000",
                                                      "headers": "X-Frame-Options: SAMEORIGIN|X-A: b"}))
        self.assertEqual(st, "HTTP/1.1 401 Unauthorized")
        self.assertEqual(hdr["WWW-Authenticate"], 'Basic realm="NETGEAR R7000"')
        self.assertEqual((hdr["X-Frame-Options"], hdr["X-A"]), ("SAMEORIGIN", "b"))
        _, hdr, _ = self.split(probes.http_response({"status": "401", "auth": "Digest", "title": "T"}))
        self.assertEqual(hdr["WWW-Authenticate"], 'Digest realm="T"')


NS = {"s": "http://www.w3.org/2003/05/soap-envelope", "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
      "d": "http://schemas.xmlsoap.org/ws/2005/04/discovery"}


def wsd_probe(types, mid="uuid:11111111-2222-3333-4444-555555555555", action="Probe", extra=""):
    t = "<d:Types>%s</d:Types>" % types if types is not None else ""
    return ('<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="%s" xmlns:a="%s" xmlns:d="%s" '
            'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" xmlns:tdn="http://www.onvif.org/ver10/network/wsdl" '
            'xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" '
            'xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print">'
            '<s:Header><a:MessageID>%s</a:MessageID><a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>'
            '<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/%s</a:Action></s:Header>'
            '<s:Body><d:%s>%s%s</d:%s></s:Body></s:Envelope>'
            % (NS["s"], NS["a"], NS["d"], mid, action, action, t, extra, action)).encode()


class TestWSD(unittest.TestCase):
    CFG = {"types": "dn:NetworkVideoTransmitter tds:Device",
           "scopes": "onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/name/IPC",
           "xaddrs": "http://%s/onvif/device_service" % IP}

    def test_probe_match(self):
        for types in ("dn:NetworkVideoTransmitter", "tdn:NetworkVideoTransmitter", "NetworkVideoTransmitter",
                      "", None, "tds:Device dn:NetworkVideoTransmitter"):
            r = probes.wsd_reply(wsd_probe(types), self.CFG, MAC)
            self.assertIsNotNone(r, types)
            root = ET.fromstring(r)
            self.assertEqual(root.find("s:Header/a:RelatesTo", NS).text, "uuid:11111111-2222-3333-4444-555555555555")
            self.assertTrue(root.find("s:Header/a:Action", NS).text.endswith("/ProbeMatches"))
            pm = root.find("s:Body/d:ProbeMatches/d:ProbeMatch", NS)
            self.assertEqual(pm.find("d:XAddrs", NS).text, self.CFG["xaddrs"])
            self.assertEqual(pm.find("a:EndpointReference/a:Address", NS).text,
                             "urn:uuid:" + probes.dev_uuid(MAC, "wsd"))

    def test_probe_no_match(self):
        for types in ("wsdp:Device", "wprt:PrintDeviceType", "dn:NetworkVideoTransmitter wsdp:Device"):
            self.assertIsNone(probes.wsd_reply(wsd_probe(types), self.CFG, MAC), types)
        self.assertIsNone(probes.wsd_reply(b"not xml at all", self.CFG, MAC))
        self.assertIsNone(probes.wsd_reply(wsd_probe("", action="ProbeMatches"), self.CFG, MAC))
        self.assertIsNone(probes.wsd_reply(wsd_probe("", action="Hello"), self.CFG, MAC))

    def test_stable_endpoint(self):
        a = ET.fromstring(probes.wsd_reply(wsd_probe(None, mid="uuid:a"), self.CFG, MAC))
        b = ET.fromstring(probes.wsd_reply(wsd_probe(None, mid="uuid:b"), self.CFG, MAC))
        p = "s:Body/d:ProbeMatches/d:ProbeMatch/a:EndpointReference/a:Address"
        self.assertEqual(a.find(p, NS).text, b.find(p, NS).text)
        self.assertNotEqual(a.find("s:Header/a:MessageID", NS).text, b.find("s:Header/a:MessageID", NS).text)

    def test_resolve(self):
        mine = "<a:EndpointReference><a:Address>urn:uuid:%s</a:Address></a:EndpointReference>" % probes.dev_uuid(MAC, "wsd")
        r = probes.wsd_reply(wsd_probe(None, mid="urn:uuid:r1", action="Resolve", extra=mine), self.CFG, MAC)
        root = ET.fromstring(r)
        self.assertEqual(root.find("s:Header/a:RelatesTo", NS).text, "urn:uuid:r1")
        self.assertIsNotNone(root.find("s:Body/d:ResolveMatches/d:ResolveMatch/d:XAddrs", NS))
        other = mine.replace(probes.dev_uuid(MAC, "wsd"), probes.dev_uuid("02:00:00:00:00:01", "wsd"))
        self.assertIsNone(probes.wsd_reply(wsd_probe(None, action="Resolve", extra=other), self.CFG, MAC))

    def test_hello(self):
        root = ET.fromstring(probes.wsd_hello(self.CFG, MAC))
        self.assertEqual(root.tag, "{%s}Envelope" % NS["s"])
        self.assertTrue(root.find("s:Header/a:Action", NS).text.endswith("/discovery/Hello"))
        h = root.find("s:Body/d:Hello", NS)
        self.assertEqual(h.find("d:Types", NS).text, self.CFG["types"])
        self.assertEqual(h.find("d:XAddrs", NS).text, self.CFG["xaddrs"])
        self.assertEqual(h.find("d:Scopes", NS).text, self.CFG["scopes"])

    def test_xml_special_chars(self):
        cfg = dict(self.CFG, scopes="onvif://www.onvif.org/name/A&B<C>")
        root = ET.fromstring(probes.wsd_hello(cfg, MAC))
        self.assertEqual(root.find("s:Body/d:Hello/d:Scopes", NS).text, "onvif://www.onvif.org/name/A&B<C>")


class TestONVIF(unittest.TestCase):
    CFG = {"manufacturer": "Hikvision", "model": "DS-2CD2143G0-I", "firmware": "V5.5.80", "serial": "S1"}
    TDS = "{http://www.onvif.org/ver10/device/wsdl}"

    def test_datetime(self):
        code, xml = probes.onvif_reply(b'<s:Envelope><s:Body><tds:GetSystemDateAndTime/></s:Body></s:Envelope>', self.CFG)
        self.assertEqual(code, 200)
        root = ET.fromstring(xml)
        year = root.find(".//{http://www.onvif.org/ver10/schema}Year")
        self.assertEqual(int(year.text), time.gmtime().tm_year)

    def test_device_info(self):
        req = b'<s:Envelope><s:Body><tds:GetDeviceInformation/></s:Body></s:Envelope>'
        code, xml = probes.onvif_reply(req, self.CFG)
        self.assertEqual(code, 200)
        root = ET.fromstring(xml)
        self.assertEqual(root.find(".//%sManufacturer" % self.TDS).text, "Hikvision")
        self.assertEqual(root.find(".//%sModel" % self.TDS).text, "DS-2CD2143G0-I")
        self.assertEqual(root.find(".//%sFirmwareVersion" % self.TDS).text, "V5.5.80")
        code, xml = probes.onvif_reply(req, dict(self.CFG, manufacturer="A&B <x>"))
        self.assertEqual(ET.fromstring(xml).find(".//%sManufacturer" % self.TDS).text, "A&B <x>")
        code, xml = probes.onvif_reply(req, dict(self.CFG, **{"info-auth": "1"}))
        self.assertEqual(code, 400)
        root = ET.fromstring(xml)
        self.assertIsNotNone(root.find(".//{%s}Fault" % NS["s"]))
        self.assertNotIn(b"Hikvision", xml)
        self.assertEqual(probes.onvif_reply(b"<x/>", self.CFG)[0], 400)


def nb_query(name, qtype=0x20, suffix=0x00, pad=b" ", flags=0x0110, tid=b"\xbe\xef"):
    return tid + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + probes.nb_encode(name, suffix, pad) + struct.pack(">HH", qtype, 1)


class TestNetBIOS(unittest.TestCase):
    CFG = {"name": "Office-PC", "group": "HOMELAB"}

    def test_encode_roundtrip(self):
        enc = probes.nb_encode("fileserver", 0x20)
        self.assertEqual(len(enc), 34)
        self.assertEqual(enc[0], 0x20)
        self.assertEqual(enc[-1], 0)
        self.assertEqual(probes.nb_decode(enc), ("FILESERVER", 0x20))
        self.assertEqual(probes.nb_decode(probes.nb_encode("*", 0, b"\x00")), ("*", 0))
        self.assertEqual(probes.nb_encode("*", 0, b"\x00")[1:3], b"CK")
        self.assertEqual(probes.nb_decode(probes.nb_encode("A" * 20)), ("A" * 15, 0))
        self.assertEqual(probes.nb_decode(b"\x20AB"), (None, None))

    def test_name_query(self):
        for name, suffix in (("office-pc", 0x00), ("OFFICE-PC", 0x20)):
            r = probes.nbns_reply(nb_query(name, suffix=suffix), self.CFG, IP, MAC)
            self.assertIsNotNone(r)
            self.assertEqual(r[:2], b"\xbe\xef")
            self.assertTrue(r[2] & 0x80)
            self.assertEqual(struct.unpack(">H", r[6:8])[0], 1)
            rr = r[12:]
            self.assertEqual(probes.nb_decode(rr[:34]), ("OFFICE-PC", suffix))
            self.assertEqual(struct.unpack(">HHIH", rr[34:44])[::3], (0x20, 6))
            self.assertEqual(socket.inet_ntoa(rr[46:50]), IP)
            self.assertEqual(len(r), 12 + 50)

    def test_name_query_long_name(self):
        cfg = dict(self.CFG, name="LIVINGROOM-MEDIA-PC")              # > 15 chars: NetBIOS truncates
        r = probes.nbns_reply(nb_query("LIVINGROOM-MEDIA-PC"), cfg, IP, MAC)
        self.assertIsNotNone(r)
        self.assertEqual(socket.inet_ntoa(r[-4:]), IP)

    def test_other_names(self):
        self.assertIsNone(probes.nbns_reply(nb_query("OTHER-PC"), self.CFG, IP, MAC))
        self.assertIsNone(probes.nbns_reply(nb_query("OFFICE-PC", suffix=0x1C), self.CFG, IP, MAC))
        self.assertIsNone(probes.nbns_reply(nb_query("X"), {}, IP, MAC))
        self.assertIsNone(probes.nbns_reply(b"\x00" * 20, self.CFG, IP, MAC))

    def test_responses_ignored(self):
        for q in (nb_query("OFFICE-PC", flags=0x8500), nb_query("*", 0x21, pad=b"\x00", flags=0x8400)):
            self.assertIsNone(probes.nbns_reply(q, self.CFG, IP, MAC))

    def test_nbstat(self):
        for cfg, n in ((self.CFG, 4), (dict(self.CFG, master="1"), 5)):
            r = probes.nbns_reply(nb_query("*", 0x21, pad=b"\x00"), cfg, IP, MAC)
            self.assertIsNotNone(r)
            self.assertEqual(r[:2], b"\xbe\xef")
            self.assertTrue(r[2] & 0x80)
            rr = r[12:]
            self.assertEqual(probes.nb_decode(rr[:34]), ("*", 0))
            rtype, _, _, rdlen = struct.unpack(">HHIH", rr[34:44])
            self.assertEqual(rtype, 0x21)
            data = rr[44:]
            self.assertEqual(len(data), rdlen)
            self.assertEqual(data[0], n)
            names = []
            for i in range(n):
                e = data[1 + 18 * i:19 + 18 * i]
                names.append((e[:15].decode().rstrip(), e[15], bool(struct.unpack(">H", e[16:18])[0] & 0x8000)))
            self.assertIn(("OFFICE-PC", 0x00, False), names)
            self.assertIn(("OFFICE-PC", 0x20, False), names)
            self.assertIn(("HOMELAB", 0x00, True), names)
            self.assertIn(("HOMELAB", 0x1E, True), names)
            self.assertEqual((("HOMELAB", 0x1D, False) in names), n == 5)
            self.assertEqual(data[1 + 18 * n:7 + 18 * n], bytes.fromhex(MAC.replace(":", "")))
        r = probes.nbns_reply(nb_query("OFFICE-PC", 0x21), self.CFG, IP, MAC)   # NBSTAT by name
        self.assertIsNotNone(r)
        # zero-mac=1 (Samba NAS): node status carries 00:00:00:00:00:00 instead of the MAC
        r = probes.nbns_reply(nb_query("*", 0x21, pad=b"\x00"), dict(self.CFG, **{"zero-mac": "1"}), IP, MAC)
        data = r[12 + 44:]
        self.assertEqual(data[1 + 18 * data[0]:7 + 18 * data[0]], b"\x00" * 6)


def llmnr_query(name, qtype=1, flags=0, tid=b"\x12\x34"):
    q = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00" + struct.pack(">HH", qtype, 1)
    return tid + struct.pack(">HHHHH", flags, 1, 0, 0, 0) + q, q


class TestLLMNR(unittest.TestCase):
    CFG = {"name": "Office-PC"}

    def test_a_query(self):
        for name in ("office-pc", "OFFICE-PC", "Office-PC"):
            pkt, q = llmnr_query(name)
            r = probes.llmnr_reply(pkt, self.CFG, IP)
            self.assertIsNotNone(r, name)
            self.assertEqual(r[:2], b"\x12\x34")
            self.assertEqual(struct.unpack(">HHHHH", r[2:12]), (0x8000, 1, 1, 0, 0))
            self.assertEqual(r[12:12 + len(q)], q)
            ans = r[12 + len(q):]
            self.assertEqual(ans[:len(q) - 4], q[:-4])
            self.assertEqual(struct.unpack(">HHIH", ans[len(q) - 4:len(q) + 6]), (1, 1, 30, 4))
            self.assertEqual(socket.inet_ntoa(ans[-4:]), IP)

    def test_no_answer(self):
        self.assertIsNone(probes.llmnr_reply(llmnr_query("other-pc")[0], self.CFG, IP))
        self.assertIsNone(probes.llmnr_reply(llmnr_query("office-pc", qtype=28)[0], self.CFG, IP))
        self.assertIsNone(probes.llmnr_reply(llmnr_query("office-pc", flags=0x8000)[0], self.CFG, IP))
        self.assertIsNone(probes.llmnr_reply(b"\x00" * 10, self.CFG, IP))
        self.assertIsNone(probes.llmnr_reply(llmnr_query("office-pc")[0][:-3], self.CFG, IP))


# ---------------------------------------------------------------- live loopback
def read(path):
    with open(path) as f:
        return f.read()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_tcp(handler, tls=False):
    port = free_port()
    threading.Thread(target=probes.tcp_server, args=(port, handler, tls), daemon=True).start()
    end = time.time() + 5
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=1).close()
            return port
        except OSError:
            time.sleep(0.05)
    raise AssertionError("probe server on %d did not start" % port)


def recv_until(s, marker, limit=65536):
    buf = b""
    while marker not in buf and len(buf) < limit:
        d = s.recv(4096)
        if not d:
            break
        buf += d
    return buf


class TestLive(unittest.TestCase):
    def test_pjl(self):
        cfg = {"id": "HP LaserJet 400 M401dn"}
        port = start_tcp(lambda c: probes.pjl_conn(c, cfg))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"\x1b%-12345X@PJL INFO ID\r\n")
            self.assertEqual(recv_until(s, b"\x0c"), b'@PJL INFO ID\r\n"HP LaserJet 400 M401dn"\r\n\x0c')
            s.sendall(b"@PJL INFO STATUS\r\n")
            self.assertIn(b"ONLINE=TRUE", recv_until(s, b"\x0c"))

    def test_rtsp(self):
        cfg = {"server": "Dahua Rtsp Server/3.0"}
        port = start_tcp(lambda c: probes.rtsp_conn(c, cfg))
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"OPTIONS rtsp://127.0.0.1/ RTSP/1.0\r\nCSeq: 1\r\n\r\nDESCRIBE rtsp://127.0.0.1/ RTSP/1.0\r\nCSeq: 2\r\n\r\n")
            buf = b""
            while buf.count(b"\r\n\r\n") < 2:
                d = s.recv(4096)
                if not d:
                    break
                buf += d
            first, second = buf.split(b"\r\n\r\n")[:2]
            self.assertTrue(first.startswith(b"RTSP/1.0 200 OK"))
            self.assertIn(b"CSeq: 1", first)
            self.assertIn(b"Server: Dahua Rtsp Server/3.0", first)
            self.assertTrue(second.startswith(b"RTSP/1.0 401"))
            self.assertIn(b"CSeq: 2", second)

    def test_tls(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl not installed")
        with tempfile.TemporaryDirectory() as d:
            key, crt, pem = (os.path.join(d, f) for f in ("k.pem", "c.pem", "probes.pem"))
            subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt,
                            "-days", "2", "-subj", "/CN=hnslab-test-nvr"], check=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            with open(pem, "w") as f:
                f.write(read(key) + read(crt))
            old = probes.CERT
            probes.CERT = pem
            try:
                cfg = {"server": "App-webs/", "title": "NVR"}
                port = start_tcp(lambda c: probes.tls_conn(c, cfg), True)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection(("127.0.0.1", port), timeout=5) as raw:
                    with ctx.wrap_socket(raw) as s:
                        der = s.getpeercert(binary_form=True)
                        s.sendall(b"GET / HTTP/1.0\r\nHost: x\r\n\r\n")
                        resp = recv_until(s, b"</html>")
            finally:
                probes.CERT = old
            self.assertTrue(resp.startswith(b"HTTP/1.1 200 OK"))
            self.assertIn(b"\r\nServer: App-webs/\r\n", resp)
            self.assertIn(b"<title>NVR</title>", resp)
            self.assertEqual(der, ssl.PEM_cert_to_DER_cert(read(crt)))
            self.assertIn(b"hnslab-test-nvr", der)
            dec = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
            if dec:
                subject = dict(x[0] for x in dec(crt)["subject"])
                self.assertEqual(subject["commonName"], "hnslab-test-nvr")


if __name__ == "__main__":
    unittest.main()
