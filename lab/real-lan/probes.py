#!/usr/bin/env python3
"""probes.py - answer common fingerprinting probes the way the real device would.

Runs inside a device container (copied to /probes.py by start-real-lan.sh), after DHCP.
Each probe is one directive line in the device's .startup file:

    # probe: KIND key=value;key=value;...

KIND        default port   what a scanner sees
snmp        udp/161        SNMPv1/v2c GET/GETNEXT/GETBULK on the system group, ifPhysAddress,
                           plus any extra OIDs (key = OID, value = string). Wrong community: silence.
pjl         tcp/9100       PJL "@PJL INFO ID / STATUS / CONFIG" answers (JetDirect raw port)
ipp         tcp/631        IPP Get-Printer-Attributes (make-and-model, device-id, firmware, uuid)
rtsp        tcp/554        RTSP OPTIONS (Public + Server); DESCRIBE etc. -> 401 with the auth realm
mqtt        tcp/1883       MQTT CONNACK "not authorized" (3.1.1 and 5); tls=1 for 8883
tls         tcp/443        TLS handshake with the device's own self-signed certificate, then an
                           HTTP reply (server=, title=) unless http=0
http        tcp/80         HTTP with chosen Server header, title, status, Location, auth realm
wsd         udp/3702       WS-Discovery: Hello on start, ProbeMatches/ResolveMatches (ONVIF, WSD printers)
onvif       tcp/(xaddr)    ONVIF device service: GetSystemDateAndTime, GetDeviceInformation
netbios     udp/137        NetBIOS name + node-status (NBSTAT, incl. MAC) answers; llmnr=1 adds
                           LLMNR (udp/5355) for the same name
                           zero-mac=1: node status shows MAC 00:00:00:00:00:00, as Samba (NAS) does

Values may use {ip} and {mac}. Only identity strings are exposed: no real service and nothing
exploitable sits behind any probe. Python stdlib only.
"""
import argparse
import http.server
import os
import random
import re
import socket
import socketserver
import ssl
import struct
import sys
import threading
import time
import traceback
import uuid
from xml.sax.saxutils import escape as xml_escape

CERT = "/probes.pem"            # key + self-signed cert, made per device on the VM host
START = time.time() - random.randint(3, 40) * 86400   # plausible uptime: a few days to weeks


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# ---------------------------------------------------------------- config parsing
def parse_spec(spec):
    """'snmp community=public;sysDescr=a\\;b' -> ('snmp', {'community': 'public', 'sysDescr': 'a;b'})"""
    spec = spec.strip()
    kind, rest = (re.split(r"\s+", spec, maxsplit=1) + [""])[:2]   # space or tab after KIND
    cfg = {}
    for part in re.split(r"(?<!\\);", rest):
        part = part.strip()
        if not part:
            continue
        k, eq, v = part.partition("=")
        if not eq:
            raise ValueError("bad probe option %r in %r (want key=value)" % (part, spec))
        cfg[k.strip()] = v.replace("\\;", ";")
    if kind not in HANDLERS:
        raise ValueError("unknown probe kind %r" % kind)
    return kind, cfg


def expand(cfg, ip, mac):
    return {k: v.replace("{ip}", ip).replace("{mac}", mac) for k, v in cfg.items()}


def dev_uuid(mac, salt=""):
    """Stable per-device UUID (same across restarts), like a real device's."""
    return str(uuid.uuid5(uuid.NAMESPACE_OID, "hnslab:%s:%s" % (mac, salt)))


# ---------------------------------------------------------------- SNMP (BER)
def ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, data):
    return bytes([tag]) + ber_len(len(data)) + data


def ber_int(v, tag=0x02):
    """Non-negative INTEGER / TimeTicks / Counter: minimal two's-complement (leading 0 if high bit set)."""
    return tlv(tag, v.to_bytes((v.bit_length() + 8) // 8, "big"))


def oid_enc(oid):
    arcs = [int(x) for x in oid.strip(".").split(".")]
    out = bytearray([40 * arcs[0] + arcs[1]])
    for a in arcs[2:]:
        chunk = [a & 0x7F]
        a >>= 7
        while a:
            chunk.append(0x80 | (a & 0x7F))
            a >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def oid_dec(b):
    arcs = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            arcs.append(v)
            v = 0
    return ".".join(map(str, arcs))


def ber_read(buf, off):
    tag = buf[off]
    n = buf[off + 1]
    off += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[off:off + k], "big")
        off += k
    return tag, buf[off:off + n], off + n


def oid_key(oid):
    return tuple(int(x) for x in oid.split("."))


def snmp_mib(cfg, mac):
    """OID -> encoded value (BER TLV). sysUpTime is computed at reply time."""
    def s(v):
        return tlv(0x04, v.encode("utf-8", "replace"))
    mib = {
        "1.3.6.1.2.1.1.1.0": s(cfg.get("sysDescr", "")),
        "1.3.6.1.2.1.1.2.0": oid_enc(cfg.get("sysObjectID", "1.3.6.1.4.1.8072.3.2.10")),
        "1.3.6.1.2.1.1.3.0": None,
        "1.3.6.1.2.1.1.4.0": s(cfg.get("sysContact", "")),
        "1.3.6.1.2.1.1.5.0": s(cfg.get("sysName", "")),
        "1.3.6.1.2.1.1.6.0": s(cfg.get("sysLocation", "")),
        "1.3.6.1.2.1.1.7.0": ber_int(int(cfg.get("sysServices", "72"))),
        "1.3.6.1.2.1.2.1.0": ber_int(1),
        "1.3.6.1.2.1.2.2.1.1.1": ber_int(1),
        "1.3.6.1.2.1.2.2.1.2.1": s(cfg.get("ifDescr", "eth0")),
        "1.3.6.1.2.1.2.2.1.3.1": ber_int(6),                       # ethernetCsmacd
        "1.3.6.1.2.1.2.2.1.6.1": tlv(0x04, bytes.fromhex(mac.replace(":", ""))),
    }
    for k, v in cfg.items():           # extra OIDs: "1.3.6.1.2.1.25.3.2.1.3.1=HP OfficeJet ..."
        if re.fullmatch(r"1(\.\d+)+", k):
            mib[k] = s(v)
    return mib


def snmp_reply(pkt, cfg, mac):
    """Answer one SNMP v1/v2c request, or None (bad community, v3, garbage)."""
    try:
        tag, msg, _ = ber_read(pkt, 0)
        if tag != 0x30:
            return None
        _, ver, o = ber_read(msg, 0)
        version = int.from_bytes(ver, "big")
        if version not in (0, 1):
            return None
        _, comm, o = ber_read(msg, o)
        if comm.decode("latin-1") != cfg.get("community", "public"):
            return None                     # real agents stay silent on a wrong community
        ptype, pdu, _ = ber_read(msg, o)
        if ptype not in (0xA0, 0xA1, 0xA5):
            return None
        _, rid, p = ber_read(pdu, 0)
        _, f1, p = ber_read(pdu, p)
        _, f2, p = ber_read(pdu, p)
        _, vbl, _ = ber_read(pdu, p)
        req = []
        q = 0
        while q < len(vbl):
            _, vb, q = ber_read(vbl, q)
            _, oid, _ = ber_read(vb, 0)
            req.append(oid_dec(oid))
    except (IndexError, ValueError):
        return None

    mib = snmp_mib(cfg, mac)
    order = sorted(mib, key=oid_key)

    def value(oid):
        if oid == "1.3.6.1.2.1.1.3.0":
            return ber_int(int((time.time() - START) * 100) & 0xFFFFFFFF, 0x43)
        return mib[oid]

    def nxt(oid):
        k = oid_key(oid)
        for o2 in order:
            if oid_key(o2) > k:
                return o2
        return None

    out, err, eidx = [], 0, 0
    if ptype == 0xA0:                                  # GET
        for i, oid in enumerate(req):
            if oid in mib:
                out.append((oid, value(oid)))
            elif version == 0:
                err, eidx = 2, i + 1
                out.append((oid, tlv(0x05, b"")))
            else:
                out.append((oid, tlv(0x80, b"")))       # noSuchObject
    elif ptype == 0xA1:                                # GETNEXT
        for i, oid in enumerate(req):
            o2 = nxt(oid)
            if o2:
                out.append((o2, value(o2)))
            elif version == 0:
                err, eidx = 2, i + 1
                out.append((oid, tlv(0x05, b"")))
            else:
                out.append((oid, tlv(0x82, b"")))       # endOfMibView
    else:                                              # GETBULK (v2c)
        if version == 0:
            return None
        nonrep = int.from_bytes(f1, "big")
        maxrep = min(int.from_bytes(f2, "big") or 1, 32)
        for oid in req[:nonrep]:
            o2 = nxt(oid)
            out.append((o2, value(o2)) if o2 else (oid, tlv(0x82, b"")))
        for oid in req[nonrep:]:
            cur = oid
            for _ in range(maxrep):
                o2 = nxt(cur)
                if not o2:
                    out.append((cur, tlv(0x82, b"")))
                    break
                out.append((o2, value(o2)))
                cur = o2
    vbs = b"".join(tlv(0x30, oid_enc(o) + v) for o, v in out)
    pdu = tlv(0xA2, tlv(0x02, rid) + ber_int(err) + ber_int(eidx) + tlv(0x30, vbs))
    return tlv(0x30, ber_int(version) + tlv(0x04, comm) + pdu)


# ---------------------------------------------------------------- PJL (JetDirect 9100)
def pjl_reply(line, cfg):
    """One PJL command line -> answer bytes (or b'')."""
    cmd = line.replace("\x1b%-12345X", "").strip().upper()
    model = cfg.get("id", "")
    if cmd.startswith("@PJL INFO ID"):
        return ('@PJL INFO ID\r\n"%s"\r\n\x0c' % model).encode()
    if cmd.startswith("@PJL INFO STATUS"):
        return b'@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY="Ready"\r\nONLINE=TRUE\r\n\x0c'
    if cmd.startswith("@PJL INFO PRODINFO") or cmd.startswith("@PJL INFO CONFIG"):
        body = "@PJL INFO %s\r\nMODEL=\"%s\"\r\n" % (cmd.split()[2], model)
        if cfg.get("firmware"):
            body += 'FIRMWARE="%s"\r\n' % cfg["firmware"]
        if cfg.get("serial"):
            body += 'SERIALNUMBER="%s"\r\n' % cfg["serial"]
        return (body + "\x0c").encode()
    if cmd.startswith("@PJL INFO"):
        return ("%s\r\n\x0c" % cmd).encode()
    return b""


def pjl_conn(c, cfg):
    buf = b""
    while True:
        d = c.recv(4096)
        if not d:
            return
        buf = (buf + d)[-65536:]                     # print data is drained, never stored
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            r = pjl_reply(line.decode("latin-1"), cfg)
            if r:
                c.sendall(r)


# ---------------------------------------------------------------- IPP (631)
def ipp_attr(tag, name, values):
    out = b""
    for i, v in enumerate(values if isinstance(values, list) else [values]):
        n = name.encode() if i == 0 else b""
        out += bytes([tag]) + struct.pack(">H", len(n)) + n + struct.pack(">H", len(v)) + v
    return out


def ipp_reply(body, cfg, ip, mac):
    """IPP request body -> response body (Get-Printer-Attributes and friends)."""
    if len(body) < 8:
        return None
    rid = body[4:8]
    mm = cfg.get("make-model", "")
    t, e = lambda s: s.encode(), lambda n: struct.pack(">I", n)
    attrs = (b"\x01" + ipp_attr(0x47, "attributes-charset", t("utf-8"))
             + ipp_attr(0x48, "attributes-natural-language", t("en")) + b"\x04"
             + ipp_attr(0x45, "printer-uri-supported", t("ipp://%s:631/%s" % (ip, cfg.get("path", "ipp/print"))))
             + ipp_attr(0x44, "uri-security-supported", t("none"))
             + ipp_attr(0x42, "printer-name", t(cfg.get("name", mm)))
             + ipp_attr(0x41, "printer-info", t(cfg.get("info", mm)))
             + ipp_attr(0x41, "printer-make-and-model", t(mm))
             + ipp_attr(0x41, "printer-location", t(cfg.get("location", "")))
             + ipp_attr(0x23, "printer-state", e(3))
             + ipp_attr(0x44, "printer-state-reasons", t("none"))
             + ipp_attr(0x22, "printer-is-accepting-jobs", b"\x01")
             + ipp_attr(0x44, "ipp-versions-supported", [t("1.1"), t("2.0")])
             + ipp_attr(0x23, "operations-supported", [e(x) for x in (2, 4, 5, 8, 9, 10, 11)])
             + ipp_attr(0x49, "document-format-supported",
                        [t(x) for x in cfg.get("formats", "application/pdf,image/urf,image/jpeg").split(",")])
             + ipp_attr(0x45, "printer-uuid", t("urn:uuid:" + dev_uuid(mac, "ipp"))))
    if cfg.get("device-id"):
        attrs += ipp_attr(0x41, "printer-device-id", t(cfg["device-id"]))
    if cfg.get("firmware"):
        attrs += ipp_attr(0x41, "printer-firmware-string-version", t(cfg["firmware"]))
    return b"\x02\x00\x00\x00" + rid + attrs + b"\x03"


# ---------------------------------------------------------------- RTSP (554)
def rtsp_reply(req, cfg):
    lines = req.decode("latin-1").split("\r\n")
    parts = lines[0].split()
    if len(parts) < 3 or not parts[2].startswith("RTSP/"):
        return b"RTSP/1.0 400 Bad Request\r\n\r\n"
    cseq = next((l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("cseq:")), "1")
    hdr = ["CSeq: %s" % cseq]
    if cfg.get("server"):
        hdr.append("Server: %s" % cfg["server"])
    hdr.append(time.strftime("Date: %a, %b %d %Y %H:%M:%S GMT", time.gmtime()))
    if parts[0].upper() == "OPTIONS":
        hdr.append("Public: " + cfg.get("public",
                   "OPTIONS, DESCRIBE, SETUP, TEARDOWN, PLAY, PAUSE, GET_PARAMETER, SET_PARAMETER"))
        return ("RTSP/1.0 200 OK\r\n" + "\r\n".join(hdr) + "\r\n\r\n").encode()
    realm = cfg.get("realm", "RTSP Server")
    if cfg.get("auth", "digest") == "basic":
        hdr.append('WWW-Authenticate: Basic realm="%s"' % realm)
    else:
        hdr.append('WWW-Authenticate: Digest realm="%s", nonce="%032x"' % (realm, random.getrandbits(128)))
    return ("RTSP/1.0 401 Unauthorized\r\n" + "\r\n".join(hdr) + "\r\n\r\n").encode()


def rtsp_conn(c, cfg):
    buf = b""
    while True:
        d = c.recv(4096)
        if not d:
            return
        buf += d
        while b"\r\n\r\n" in buf:
            req, buf = buf.split(b"\r\n\r\n", 1)
            c.sendall(rtsp_reply(req, cfg))
        if len(buf) > 16384:
            return


# ---------------------------------------------------------------- MQTT (1883 / 8883)
def mqtt_reply(data):
    """CONNECT packet -> CONNACK 'not authorized' (v3.1.1 rc=5, v5 rc=0x87)."""
    if not data or data[0] >> 4 != 1:
        return None
    i, mult, n = 1, 1, 0                  # remaining length (varint)
    while i < len(data):
        n += (data[i] & 0x7F) * mult
        mult *= 128
        i += 1
        if not data[i - 1] & 0x80:
            break
    try:
        plen = struct.unpack(">H", data[i:i + 2])[0]
        level = data[i + 2 + plen]
    except (struct.error, IndexError):
        level = 4
    return b"\x20\x03\x00\x87\x00" if level == 5 else b"\x20\x02\x00\x05"


def mqtt_conn(c, cfg):
    c.settimeout(10)
    r = mqtt_reply(c.recv(4096))
    if r:
        c.sendall(r)


# ---------------------------------------------------------------- HTTP / TLS
def http_response(cfg, path="/"):
    status = int(cfg.get("status", "200"))
    reason = {200: "OK", 301: "Moved Permanently", 302: "Found", 401: "Unauthorized",
              403: "Forbidden", 404: "Not Found"}.get(status, "OK")
    title = cfg.get("title", "")
    body = ("<html><head><title>%s</title></head><body>%s</body></html>\n"
            % (title, cfg.get("body", ""))).encode() if status != 301 else b""
    hdr = ["HTTP/1.1 %d %s" % (status, reason)]
    if cfg.get("server"):
        hdr.append("Server: " + cfg["server"])
    hdr.append(time.strftime("Date: %a, %d %b %Y %H:%M:%S GMT", time.gmtime()))
    if status in (301, 302) and cfg.get("location"):
        hdr.append("Location: " + cfg["location"])
    if status == 401:
        hdr.append('WWW-Authenticate: %s realm="%s"' % (cfg.get("auth", "Basic"), cfg.get("realm", title)))
    for h in filter(None, cfg.get("headers", "").split("|")):
        hdr.append(h.strip())
    hdr += ["Content-Type: text/html", "Content-Length: %d" % len(body), "Connection: close"]
    return ("\r\n".join(hdr) + "\r\n\r\n").encode() + body


def read_http_request(c):
    buf = b""
    while b"\r\n\r\n" not in buf and len(buf) < 16384:
        d = c.recv(4096)
        if not d:
            break
        buf += d
    head, _, rest = buf.partition(b"\r\n\r\n")
    m = re.search(rb"(?im)^content-length:\s*(\d+)", head)
    need = int(m.group(1)) if m else 0
    while len(rest) < min(need, 1 << 20):
        d = c.recv(65536)
        if not d:
            break
        rest += d
    return head.decode("latin-1"), rest


def http_conn(c, cfg):
    head, _ = read_http_request(c)
    if head:
        path = head.split(" ")[1] if " " in head else "/"
        c.sendall(http_response(cfg, path))


def tls_conn(c, cfg):
    if cfg.get("http", "1") == "1":
        http_conn(c, cfg)
    else:
        c.settimeout(30)
        while c.recv(4096):
            pass


def ipp_conn(c, cfg, ip, mac):
    head, body = read_http_request(c)
    if not head:
        return
    srv = cfg.get("server", "")
    if head.startswith("POST") and "application/ipp" in head.lower():
        r = ipp_reply(body, cfg, ip, mac) or b""
        hdr = "HTTP/1.1 200 OK\r\nContent-Type: application/ipp\r\nContent-Length: %d\r\n" % len(r)
    else:
        mm = cfg.get("make-model", "")
        r = ("<html><head><title>%s</title></head><body>%s</body></html>\n" % (mm, mm)).encode()
        hdr = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n" % len(r)
    if srv:
        hdr += "Server: %s\r\n" % srv
    c.sendall((hdr + "Connection: close\r\n\r\n").encode() + r)


# ---------------------------------------------------------------- WS-Discovery (3702) + ONVIF
WSD_NS = ('xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
          'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
          'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
          'xmlns:dn="http://www.onvif.org/ver10/network/wsdl" '
          'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
          'xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof" '
          'xmlns:wprt="http://schemas.microsoft.com/windows/2006/08/wdp/print" '
          'xmlns:wscn="http://schemas.microsoft.com/windows/2006/08/wdp/scan" '
          'xmlns:pub="http://schemas.microsoft.com/windows/pub/2005/07"')
WSD_ANON = "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
WSD_ACT = "http://schemas.xmlsoap.org/ws/2005/04/discovery/"


def wsd_body(cfg, mac):
    return ("<a:EndpointReference><a:Address>urn:uuid:%s</a:Address></a:EndpointReference>"
            "<d:Types>%s</d:Types><d:Scopes>%s</d:Scopes><d:XAddrs>%s</d:XAddrs>"
            "<d:MetadataVersion>1</d:MetadataVersion>"
            % (dev_uuid(mac, "wsd"), xml_escape(cfg.get("types", "")), xml_escape(cfg.get("scopes", "")),
               xml_escape(cfg.get("xaddrs", ""))))


def wsd_qnames(types, xml):
    """'dn:NetworkVideoTransmitter tds:Device' -> {(namespace URI or None, local name)}"""
    ns = dict(re.findall(r'xmlns:([\w.-]+)\s*=\s*["\']([^"\']*)["\']', xml))
    out = set()
    for t in types.split():
        prefix, _, local = t.rpartition(":")
        out.add((ns.get(prefix), local))
    return out


def wsd_types_match(want, mine):
    """Every wanted type must be one of ours: same local name and, when both prefixes resolve,
    the same namespace (tdn:/dn:NetworkVideoTransmitter match; wsdp:Device != tds:Device)."""
    return all(any(lw == lm and (nw is None or nm is None or nw == nm) for nm, lm in mine)
               for nw, lw in want)


def wsd_envelope(action, to, body, relates=None):
    rel = "<a:RelatesTo>%s</a:RelatesTo>" % relates if relates else ""
    return ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope %s><s:Header>'
            "<a:MessageID>uuid:%s</a:MessageID>%s<a:To>%s</a:To><a:Action>%s%s</a:Action>"
            "</s:Header><s:Body>%s</s:Body></s:Envelope>"
            % (WSD_NS, uuid.uuid4(), rel, to, WSD_ACT, action, body)).encode()


def wsd_reply(pkt, cfg, mac):
    txt = pkt.decode("utf-8", "replace")
    m = re.search(r"<(?:\w+:)?MessageID[^>]*>\s*([^<\s]+)", txt)
    if not m:
        return None
    if re.search(r"<(?:\w+:)?Action[^>]*>[^<]*discovery/Probe\s*<", txt):
        want = re.search(r"<(?:\w+:)?Types[^>]*>([^<]*)<", txt)
        mine = cfg.get("types", "")
        if want and want.group(1).strip():
            # compare namespace + local name, not the prefix: "tdn:NetworkVideoTransmitter" matches
            # our "dn:NetworkVideoTransmitter" because both prefixes map to the same namespace URI
            if not wsd_types_match(wsd_qnames(want.group(1), txt), wsd_qnames(mine, WSD_NS)):
                return None
        return wsd_envelope("ProbeMatches", WSD_ANON,
                            "<d:ProbeMatches><d:ProbeMatch>%s</d:ProbeMatch></d:ProbeMatches>"
                            % wsd_body(cfg, mac), m.group(1))
    if re.search(r"<(?:\w+:)?Action[^>]*>[^<]*discovery/Resolve\s*<", txt) and dev_uuid(mac, "wsd") in txt:
        return wsd_envelope("ResolveMatches", WSD_ANON,
                            "<d:ResolveMatches><d:ResolveMatch>%s</d:ResolveMatch></d:ResolveMatches>"
                            % wsd_body(cfg, mac), m.group(1))
    return None


def wsd_hello(cfg, mac):
    return wsd_envelope("Hello", "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
                        "<d:Hello>%s</d:Hello>" % wsd_body(cfg, mac))


def onvif_reply(body, cfg):
    """ONVIF device-service SOAP request -> (status, response xml)."""
    txt = body.decode("utf-8", "replace")
    env = ('<?xml version="1.0" encoding="UTF-8"?><s:Envelope '
           'xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
           'xmlns:tds="http://www.onvif.org/ver10/device/wsdl" '
           'xmlns:tt="http://www.onvif.org/ver10/schema"><s:Body>%s</s:Body></s:Envelope>')
    if "GetSystemDateAndTime" in txt:
        g = time.gmtime()
        return 200, (env % ("<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime>"
                            "<tt:DateTimeType>NTP</tt:DateTimeType><tt:DaylightSavings>false</tt:DaylightSavings>"
                            "<tt:UTCDateTime><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute>"
                            "<tt:Second>%d</tt:Second></tt:Time><tt:Date><tt:Year>%d</tt:Year>"
                            "<tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:UTCDateTime>"
                            "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>"
                            % (g.tm_hour, g.tm_min, g.tm_sec, g.tm_year, g.tm_mon, g.tm_mday))).encode()
    if "GetDeviceInformation" in txt and cfg.get("info-auth", "0") == "0":
        return 200, (env % ("<tds:GetDeviceInformationResponse><tds:Manufacturer>%s</tds:Manufacturer>"
                            "<tds:Model>%s</tds:Model><tds:FirmwareVersion>%s</tds:FirmwareVersion>"
                            "<tds:SerialNumber>%s</tds:SerialNumber><tds:HardwareId>%s</tds:HardwareId>"
                            "</tds:GetDeviceInformationResponse>"
                            % tuple(xml_escape(cfg.get(k, "")) for k in ("manufacturer", "model", "firmware",
                                                              "serial", "hardware")))).encode()
    fault = ("<s:Fault><s:Code><s:Value>s:Sender</s:Value><s:Subcode><s:Value>ter:NotAuthorized"
             "</s:Value></s:Subcode></s:Code><s:Reason><s:Text xml:lang=\"en\">Sender not Authorized"
             "</s:Text></s:Reason></s:Fault>")
    return 400, (env.replace('xmlns:tt=', 'xmlns:ter="http://www.onvif.org/ver10/error" xmlns:tt=')
                 % fault).encode()


def onvif_conn(c, cfg):
    head, body = read_http_request(c)
    if not head:
        return
    code, xml = onvif_reply(body, cfg)
    hdr = "HTTP/1.1 %d %s\r\n" % (code, "OK" if code == 200 else "Bad Request")
    if cfg.get("server"):
        hdr += "Server: %s\r\n" % cfg["server"]
    hdr += "Content-Type: application/soap+xml; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(xml)
    c.sendall(hdr.encode() + xml)


# ---------------------------------------------------------------- NetBIOS (137) + LLMNR (5355)
def nb_encode(name, suffix=0x00, pad=b" "):
    raw = name.upper().encode()[:15].ljust(15, pad) + bytes([suffix])
    return b"\x20" + bytes(c for b in raw for c in (0x41 + (b >> 4), 0x41 + (b & 0x0F))) + b"\x00"


def nb_decode(enc):
    if len(enc) < 34 or enc[0] != 0x20:
        return None, None
    raw = bytes(((enc[1 + 2 * i] - 0x41) << 4) | (enc[2 + 2 * i] - 0x41) for i in range(16))
    return raw[:15].rstrip(b" \x00").decode("latin-1"), raw[15]


def nbns_reply(pkt, cfg, ip, mac):
    if len(pkt) < 12 + 34 + 4 or pkt[2] & 0x80:       # too short, or a response
        return None
    tid, qd = pkt[0:2], struct.unpack(">H", pkt[4:6])[0]
    if qd != 1:
        return None
    qname = pkt[12:12 + 34]
    qtype = struct.unpack(">H", pkt[46:48])[0]
    name, suffix = nb_decode(qname)
    me = cfg.get("name", "").upper()[:15]               # NetBIOS names are at most 15 chars
    group = cfg.get("group", "WORKGROUP").upper()[:15]
    if qtype == 0x20 and name and name.upper() == me and suffix in (0x00, 0x20):
        rr = qname + b"\x00\x20\x00\x01" + struct.pack(">IH", 300000, 6) + b"\x00\x00" + socket.inet_aton(ip)
        return tid + b"\x85\x00\x00\x00\x00\x01\x00\x00\x00\x00" + rr
    if qtype == 0x21 and (name == "*" or (name or "").upper() == me):
        names = [(me, 0x00, 0x0400), (me, 0x20, 0x0400), (group, 0x00, 0x8400)]
        if cfg.get("master", "0") == "1":
            names.append((group, 0x1D, 0x0400))
        names.append((group, 0x1E, 0x8400))
        data = bytes([len(names)]) + b"".join(
            n.encode()[:15].ljust(15, b" ") + bytes([s]) + struct.pack(">H", fl) for n, s, fl in names)
        stats_mac = "00:00:00:00:00:00" if cfg.get("zero-mac", "0") == "1" else mac   # Samba sends zeros
        data += bytes.fromhex(stats_mac.replace(":", "")) + b"\x00" * 40
        rr = qname + b"\x00\x21\x00\x01" + struct.pack(">IH", 0, len(data)) + data
        return tid + b"\x84\x00\x00\x00\x00\x01\x00\x00\x00\x00" + rr
    return None


def llmnr_reply(pkt, cfg, ip):
    if len(pkt) < 17 or pkt[2] & 0x80 or struct.unpack(">H", pkt[4:6])[0] != 1:
        return None
    o, labels = 12, []
    while o < len(pkt) and pkt[o]:
        labels.append(pkt[o + 1:o + 1 + pkt[o]].decode("latin-1"))
        o += 1 + pkt[o]
    q_end = o + 5
    if q_end > len(pkt):
        return None
    qtype = struct.unpack(">H", pkt[o + 1:o + 3])[0]
    if ".".join(labels).lower() != cfg.get("name", "").lower() or qtype not in (1, 255):
        return None
    question = pkt[12:q_end]
    rr = question[:-4] + b"\x00\x01\x00\x01" + struct.pack(">IH", 30, 4) + socket.inet_aton(ip)
    return pkt[0:2] + b"\x80\x00\x00\x01\x00\x01\x00\x00\x00\x00" + question + rr


# ---------------------------------------------------------------- socket plumbing
def tcp_server(port, handler, tls=False):
    ctx = None
    if tls:
        if not os.path.exists(CERT):
            log("tcp/%d: no certificate (%s), TLS probe skipped" % (port, CERT))
            return
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT)
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.listen(32)

    def one(c):
        try:
            c.settimeout(30)
            if ctx:
                c = ctx.wrap_socket(c, server_side=True)
            handler(c)
        except (OSError, ssl.SSLError, ValueError):
            pass
        finally:
            try:
                c.close()
            except OSError:
                pass
    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def udp_server(port, handler, group=None, ip=None, on_start=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.bind(("", port))
    if group:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(group) + socket.inet_aton(ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
    if on_start:
        on_start(s)
    while True:
        pkt, src = s.recvfrom(65535)
        if src[0] == ip:
            continue
        try:
            r = handler(pkt)
        except Exception:                      # never let one odd packet kill the probe
            r = None
        if r:
            s.sendto(r, src)


def run_probe(kind, cfg, ip, mac):
    port = int(cfg.get("port", DEFAULT_PORT.get(kind, 0)))
    tls = cfg.get("tls", "0") == "1"
    if kind == "snmp":
        udp_server(port, lambda p: snmp_reply(p, cfg, mac), ip=ip)
    elif kind == "pjl":
        tcp_server(port, lambda c: pjl_conn(c, cfg))
    elif kind == "ipp":
        tcp_server(port, lambda c: ipp_conn(c, cfg, ip, mac), tls)
    elif kind == "rtsp":
        tcp_server(port, lambda c: rtsp_conn(c, cfg))
    elif kind == "mqtt":
        tcp_server(port, lambda c: mqtt_conn(c, cfg), tls)
    elif kind == "http":
        tcp_server(port, lambda c: http_conn(c, cfg), tls)
    elif kind == "tls":
        tcp_server(port, lambda c: tls_conn(c, cfg), True)
    elif kind == "onvif":
        tcp_server(port, lambda c: onvif_conn(c, cfg))
    elif kind == "wsd":
        def hello(s):
            for _ in range(2):
                s.sendto(wsd_hello(cfg, mac), ("239.255.255.250", 3702))
                time.sleep(random.uniform(0.1, 0.5))
        udp_server(port, lambda p: wsd_reply(p, cfg, mac), "239.255.255.250", ip, hello)
    elif kind == "netbios":
        if cfg.get("llmnr", "0") == "1":
            threading.Thread(target=udp_server, daemon=True,
                             args=(5355, lambda p: llmnr_reply(p, cfg, ip), "224.0.0.252", ip)).start()
        udp_server(port, lambda p: nbns_reply(p, cfg, ip, mac), ip=ip)


DEFAULT_PORT = {"snmp": 161, "pjl": 9100, "ipp": 631, "rtsp": 554, "mqtt": 1883, "tls": 443,
                "http": 80, "wsd": 3702, "onvif": 80, "netbios": 137}
HANDLERS = set(DEFAULT_PORT)


def probe_ports(kind, cfg):
    """[(proto, port)] a probe listens on (used by start-real-lan.sh and the tests)."""
    proto = "udp" if kind in ("snmp", "wsd", "netbios") else "tcp"
    out = [(proto, int(cfg.get("port", DEFAULT_PORT[kind])))]
    if kind == "netbios" and cfg.get("llmnr", "0") == "1":
        out.append(("udp", 5355))
    return out


def wait_for_ip(timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))
            ip = s.getsockname()[0]
            if ip and not ip.startswith(("0.", "127.")):
                return ip
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(2)
    raise SystemExit("probes.py: no IPv4 address after %ds" % timeout)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--probe", action="append", default=[], help="'KIND k=v;k=v' (repeatable)")
    ap.add_argument("--ports", action="store_true", help="print 'proto/port' per probe and exit")
    a = ap.parse_args()
    specs = [parse_spec(p) for p in a.probe]
    if a.ports:
        for kind, cfg in specs:
            for proto, port in probe_ports(kind, cfg):
                print("%s/%d" % (proto, port))
        return
    ip = wait_for_ip()
    try:
        mac = open("/sys/class/net/eth0/address").read().strip()
    except OSError:
        mac = "02:00:00:00:00:00"

    def guarded(kind, cfg):
        while True:
            try:
                run_probe(kind, cfg, ip, mac)
                return
            except Exception:
                log("%s probe crashed, restarting in 10 s:\n%s" % (kind, traceback.format_exc()))
                time.sleep(10)
    for kind, cfg in specs:
        cfg = expand(cfg, ip, mac)
        log("probe %s on %s" % (kind, ", ".join("%s/%d" % pp for pp in probe_ports(kind, cfg))))
        threading.Thread(target=guarded, args=(kind, cfg), daemon=True).start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
