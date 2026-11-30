#!/usr/bin/env python3
"""announce.py - make one simulated device discoverable on the real LAN.

Runs inside a device container after its startup script has obtained a DHCP
lease. Provides:
  * mDNS (RFC 6762 like mDNSResponder/avahi: probe + rename on conflict, announce,
    known-answer suppression, NSEC, reverse PTR): A record for <name>.local, optional model
    (<name>._device-info._tcp TXT "model=..."), and optional DNS-SD services
    (PTR/SRV/TXT, e.g. _airplay._tcp, _googlecast._tcp, _ipp._tcp).
  * SSDP: (only with --upnp-port) answers M-SEARCH and sends NOTIFY alive,
    pointing LOCATION at the device's UPnP description XML.

Scanners (Fing, nmap broadcast scripts, router UIs) combine these with the
DHCP host-name and MAC OUI to name and classify devices.
Python stdlib only (kathara/base has no avahi / upnpd).
"""
import argparse
import random
import re
import socket
import struct
import threading
import time
import uuid

MDNS_GRP, MDNS_PORT = "224.0.0.251", 5353
SSDP_GRP, SSDP_PORT = "239.255.255.250", 1900
T_A, T_PTR, T_TXT, T_AAAA, T_SRV, T_NSEC, T_ANY = 1, 12, 16, 28, 33, 47, 255


def wait_for_ip(timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))  # no packet is sent; just picks a source IP
            ip = s.getsockname()[0]
            if ip and not ip.startswith(("0.", "127.")):
                return ip
        except OSError:
            pass
        finally:
            s.close()
        time.sleep(2)
    raise SystemExit("announce.py: no IPv4 address after %ds" % timeout)


def mcast_socket(group, port, ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        except OSError:
            pass
    s.bind(("", port))
    mreq = socket.inet_aton(group) + socket.inet_aton(ip)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255 if port == MDNS_PORT else 4)
    return s


# ---------------------------------------------------------------- mDNS
def dns_name(n):
    out = b""
    for p in n.strip(".").split("."):
        b = p.encode("utf-8")[:63]
        out += bytes([len(b)]) + b
    return out + b"\0"


def txt_rdata(items):
    out = b"".join(bytes([len(i.encode()[:255])]) + i.encode()[:255] for i in items if i)
    return out or b"\0"


def read_name(buf, off):
    labels, jumped, end = [], False, off
    for _ in range(64):
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                end = off + 2
            jumped, off = True, ptr
            continue
        labels.append(buf[off + 1: off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels).lower(), (end if jumped else off)


class Rec:
    """One resource record. unique = owned by this device (cache-flush bit, probed on start)."""
    __slots__ = ("name", "rtype", "rdata", "unique", "ttl", "target")

    def __init__(self, name, rtype, rdata, unique, ttl=None, target=None):
        self.name, self.rtype, self.rdata, self.unique = name, rtype, rdata, unique
        # mDNSResponder TTLs: host-related records 120 s, the rest 75 min
        self.ttl = ttl if ttl is not None else (120 if rtype in (T_A, T_SRV, T_NSEC) else 4500)
        self.target = target          # PTR target name (for known-answer matching)

    def wire(self, legacy=False, flush=True):
        cls = 0x8001 if (self.unique and flush and not legacy) else 0x0001
        ttl = 10 if legacy else self.ttl
        return dns_name(self.name) + struct.pack("!HHIH", self.rtype, cls, ttl, len(self.rdata)) + self.rdata


def nsec_rdata(name, types):
    """NSEC as mDNS uses it (RFC 6762 6.1): next name = own name, bitmap of the types that exist."""
    bm = bytearray(max(types) // 8 + 1)
    for t in types:
        bm[t // 8] |= 0x80 >> (t % 8)
    return dns_name(name) + bytes([0, len(bm)]) + bytes(bm)


def build_records(name, ip, model, services, friendly=None):
    """services: (type, port, txt) or (type, port, txt, instance). Instance names default to the
    friendly name (or the host label): real devices use their device name ("Living Room")."""
    host = name + ".local"
    a_rec = Rec(host, T_A, socket.inet_aton(ip), True)
    rev = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
    recs = [a_rec, Rec(rev, T_PTR, dns_name(host), True, ttl=120, target=host.lower()),
            Rec(host, T_NSEC, nsec_rdata(host, [T_A]), True)]
    if model:
        inst = "%s._device-info._tcp.local" % (friendly or name)
        recs.append(Rec(inst, T_TXT, txt_rdata(["model=" + model]), True))
        recs.append(Rec("_device-info._tcp.local", T_PTR, dns_name(inst), False, target=inst.lower()))
    for svc in services:
        stype, port, txt = svc[:3]
        label = (svc[3] if len(svc) > 3 else None) or friendly or name
        stype_l = stype + ".local"
        inst = "%s.%s" % (label, stype_l)
        recs.append(Rec("_services._dns-sd._udp.local", T_PTR, dns_name(stype_l), False,
                        target=stype_l.lower()))
        recs.append(Rec(stype_l, T_PTR, dns_name(inst), False, target=inst.lower()))
        recs.append(Rec(inst, T_SRV, struct.pack("!HHH", 0, 0, port) + dns_name(host), True))
        recs.append(Rec(inst, T_TXT, txt_rdata(txt), True))
        recs.append(Rec(inst, T_NSEC, nsec_rdata(inst, [T_TXT, T_SRV]), True))
    seen, out = set(), []          # drop duplicates (e.g. two services of one type)
    for r in recs:
        k = (r.name.lower(), r.rtype, r.rdata)
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out


def packet(answers, additional=(), qid=0, questions=b"", qdcount=0, legacy=False):
    hdr = struct.pack("!HHHHHH", qid, 0x8400, qdcount, len(answers), 0, len(additional))
    return hdr + questions + b"".join(r.wire(legacy) for r in answers) + \
        b"".join(r.wire(legacy) for r in additional)


def probe_packet(recs, qu):
    """RFC 6762 8.1 probe: ANY questions for every name we own, proposed records in Authority."""
    owned = [r for r in recs if r.unique and r.rtype != T_NSEC]
    names = list(dict.fromkeys(r.name for r in owned))
    q = b"".join(dns_name(n) + struct.pack("!HH", T_ANY, 0x8001 if qu else 0x0001) for n in names)
    hdr = struct.pack("!HHHHHH", 0, 0, len(names), 0, len(owned), 0)
    return hdr + q + b"".join(r.wire(flush=False) for r in owned)


def known_answers(buf, off, count):
    """Records the querier already has: (name, type, rdata or PTR target, ttl), RFC 6762 7.1."""
    known = []
    for _ in range(count):
        n, off = read_name(buf, off)
        rtype, _cls, ttl, rdlen = struct.unpack("!HHIH", buf[off: off + 10])
        val = read_name(buf, off + 10)[0] if rtype == T_PTR else bytes(buf[off + 10: off + 10 + rdlen])
        known.append((n, rtype, val, ttl))
        off += 10 + rdlen
    return known


def suppressed(r, known):
    want = r.target if r.rtype == T_PTR else r.rdata
    return any(n == r.name.lower() and t == r.rtype and v == want and ttl >= r.ttl // 2
               for n, t, v, ttl in known)


def renamed(label, n):
    """Apple-style rename after a name conflict: 'iPhone' -> 'iPhone (2)'; host 'iPhone' -> 'iPhone-2'."""
    return label if n < 2 else "%s (%d)" % (label, n)


def listen_ports(ports, delay=5):
    """A real device listens on every port it advertises. Accept-and-close listeners on those TCP
    ports that nothing in the container serves yet (started late so real servers/probes bind first)."""
    def serve(sock):
        while True:
            try:
                c, _ = sock.accept()
                c.close()
            except OSError:
                time.sleep(1)

    def run():
        time.sleep(delay)
        for p in sorted(set(ports)):
            sock = socket.socket()
            try:
                sock.bind(("", p))          # no SO_REUSEADDR: fails if a real server has it
                sock.listen(16)
            except OSError:
                sock.close()
                continue
            threading.Thread(target=serve, args=(sock,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()


def response_names(buf):
    """Owner names of all records in a response packet (answer + authority + additional)."""
    qd, an, ns, ar = struct.unpack("!HHHH", buf[4:12])
    off, names = 12, set()
    for _ in range(qd):
        _n, off = read_name(buf, off)
        off += 4
    for _ in range(an + ns + ar):
        n, off = read_name(buf, off)
        rdlen = struct.unpack("!H", buf[off + 8: off + 10])[0]
        names.add(n)
        off += 10 + rdlen
    return names


def mdns_loop(name, ip, model, services, friendly=None):
    s = mcast_socket(MDNS_GRP, MDNS_PORT, ip)
    st = {"inst": 1, "host": 1, "probing": True, "conflict": set()}

    def build():
        host_label = name if st["host"] < 2 else "%s-%d" % (name, st["host"])
        label = renamed(friendly or name, st["inst"])
        svcs = [(sv[0], sv[1], sv[2], renamed(sv[3], st["inst"]) if len(sv) > 3 and sv[3] else label)
                for sv in services]
        recs = build_records(host_label, ip, model, svcs, label)
        st.update(recs=recs, host_name=(host_label + ".local").lower(), a_rec=recs[0],
                  nsec_of={r.name.lower(): r for r in recs if r.rtype == T_NSEC},
                  normal=[r for r in recs if r.rtype != T_NSEC],
                  owned={r.name.lower() for r in recs if r.unique})

    build()

    def joiner():
        # What a real responder does after joining: probe its names 3x, 250 ms apart (first with
        # the QU bit). If another device answers for one of them, rename ("iPhone (2)",
        # "iPhone-2.local") and probe again. Then announce, repeated after 1 s and 2 s
        # (mDNSResponder). No periodic re-announcing afterwards: real devices only answer queries.
        for _attempt in range(20):
            st["conflict"] = set()
            for i in range(3):
                s.sendto(probe_packet(st["recs"], qu=(i == 0)), (MDNS_GRP, MDNS_PORT))
                time.sleep(0.25)
            time.sleep(0.25)
            if not st["conflict"]:
                break
            if st["host_name"] in st["conflict"]:
                st["host"] += 1
            if st["conflict"] - {st["host_name"]}:
                st["inst"] += 1
            build()
            print("announce: name conflict, now %s / %s" % (st["host_name"], renamed(friendly or name, st["inst"])),
                  flush=True)
        st["probing"] = False
        for gap in (1, 2, 0):
            s.sendto(packet(st["normal"], list(st["nsec_of"].values())), (MDNS_GRP, MDNS_PORT))
            time.sleep(gap)

    threading.Thread(target=joiner, daemon=True).start()
    while True:
        try:
            buf, src = s.recvfrom(9000)
            if src[0] == ip:          # our own multicast, looped back
                continue
            qid, flags, qd, an = struct.unpack("!HHHH", buf[:8])
            if flags & 0x8000:       # a response: only matters while we probe (name conflict)
                if st["probing"]:
                    st["conflict"] |= response_names(buf) & st["owned"]
                continue
            recs, normal, nsec_of = st["recs"], st["normal"], st["nsec_of"]
            host, a_rec = st["host_name"], st["a_rec"]
            off, answers, qraw, nq, unicast = 12, [], b"", 0, False
            for _ in range(qd):
                q, off = read_name(buf, off)
                qtype, qclass = struct.unpack("!HH", buf[off: off + 4])
                off += 4
                hit = [r for r in normal if r.name.lower() == q and qtype in (r.rtype, T_ANY)]
                if not hit and q in nsec_of and qtype != T_ANY:
                    hit = [nsec_of[q]]          # e.g. AAAA for this IPv4-only host: NSEC = "none"
                if hit:
                    answers += [r for r in hit if r not in answers]
                    qraw += dns_name(q) + struct.pack("!HH", qtype, 1)
                    nq += 1
                    unicast = unicast or bool(qclass & 0x8000)
            if not answers:
                continue
            legacy = src[1] != MDNS_PORT
            if an and not legacy:
                known = known_answers(buf, off, an)
                answers = [r for r in answers if not suppressed(r, known)]
                if not answers:
                    continue
            # extra records so a PTR/SRV answer is usable without follow-up queries
            extra = []
            for r in answers:
                if r.rtype == T_PTR and r.target:
                    extra += [x for x in normal if x.rtype in (T_SRV, T_TXT) and x.name.lower() == r.target]
                    if r.target in nsec_of and r.target != host:
                        extra.append(nsec_of[r.target])
            if any(r.rtype in (T_SRV, T_PTR) for r in answers + extra) and a_rec not in answers:
                extra.append(a_rec)
            if a_rec in answers + extra:
                extra.append(nsec_of[host])
            extra = [x for i, x in enumerate(extra) if x not in answers and x not in extra[:i]]
            if legacy:                        # legacy one-shot resolver: unicast, echo ID + question
                s.sendto(packet(answers, extra, qid, qraw, nq, legacy=True), src)
                continue
            if not all(r.unique for r in answers):
                time.sleep(random.uniform(0.02, 0.12))   # RFC 6762 6: delay shared answers
            dst = src if unicast else (MDNS_GRP, MDNS_PORT)  # QU bit: unicast reply requested
            s.sendto(packet(answers, extra), dst)
        except (IndexError, struct.error, UnicodeError, OSError):
            continue


# ---------------------------------------------------------------- SSDP
def ssdp_targets(udn, xml=""):
    """Search targets a real UPnP stack answers and announces: upnp:rootdevice, the UDN,
    then every device and service type in the description (embedded devices included)."""
    found = re.findall(r"<(?:deviceType|serviceType)>\s*([^<\s]+)\s*</", xml)
    return list(dict.fromkeys(["upnp:rootdevice", udn] + found))


def ssdp_loop(ip, port, path, udn, server, targets=None):
    loc = "http://%s:%d/%s" % (ip, port, path.lstrip("/"))
    s = mcast_socket(SSDP_GRP, SSDP_PORT, ip)
    targets = targets or ssdp_targets(udn)

    def usn(st):
        return udn if st == udn else "%s::%s" % (udn, st)

    def notify():
        while True:
            for st in targets:
                msg = ("NOTIFY * HTTP/1.1\r\nHOST: %s:%d\r\nCACHE-CONTROL: max-age=1800\r\n"
                       "LOCATION: %s\r\nNT: %s\r\nNTS: ssdp:alive\r\nSERVER: %s\r\nUSN: %s\r\n\r\n"
                       % (SSDP_GRP, SSDP_PORT, loc, st, server, usn(st)))
                s.sendto(msg.encode(), (SSDP_GRP, SSDP_PORT))
            time.sleep(60)

    threading.Thread(target=notify, daemon=True).start()
    while True:
        buf, addr = s.recvfrom(4096)
        txt = buf.decode("latin1", "replace")
        if not txt.startswith("M-SEARCH"):
            continue
        m = re.search(r"(?im)^ST:\s*(.+?)\s*$", txt)
        st = m.group(1) if m else ""
        replies = targets if st == "ssdp:all" else [st] if st in targets else []
        for r in replies:
            msg = ("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: %s\r\n"
                   "SERVER: %s\r\nST: %s\r\nUSN: %s\r\n\r\n" % (loc, server, r, usn(r)))
            s.sendto(msg.encode(), addr)


def parse_service(spec):
    """'_raop._tcp 7000 "{MAC}@Living Room" am=AppleTV14,1;vs=670.6.2'
    -> (type, port, [txt...], instance name or None). Placeholders: see fill_mac()."""
    parts = spec.split(None, 2)
    # real-world service names may contain '_' (e.g. Dyson's _dyson_mqtt._tcp)
    if len(parts) < 2 or not re.fullmatch(r"_[A-Za-z0-9_-]+\._(tcp|udp)", parts[0]):
        raise argparse.ArgumentTypeError(
            "bad --service %r (want '_type._tcp PORT [\"Instance\"] [k=v;k=v]')" % spec)
    rest, inst = (parts[2] if len(parts) == 3 else "").strip(), None
    m = re.match(r'"([^"]+)"\s*(.*)$', rest)
    if m:
        inst, rest = m.group(1).strip(), m.group(2)
        if "." in inst:
            raise argparse.ArgumentTypeError("instance name %r must not contain '.'" % inst)
    txt = [t.strip() for t in rest.split(";") if t.strip()]
    return parts[0], int(parts[1]), txt, inst


def split_model(spec):
    """'Mac16,12 "MacBook Air"' -> ('Mac16,12', 'MacBook Air')"""
    m = re.match(r'\s*(\S+)\s*(?:"([^"]+)")?\s*$', spec or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def own_mac():
    try:
        return open("/sys/class/net/eth0/address").read().strip().upper()
    except OSError:
        return "00:00:00:00:00:00"


def fill_mac(svc, mac):
    """Placeholders in instance names and TXT values, for MAC AA:BB:CC:DD:EE:FF:
    {mac} AA:BB:CC:DD:EE:FF  {macl} aa:bb:cc:dd:ee:ff  {MAC} AABBCCDDEEFF  {mac6} DDEEFF"""
    flat = mac.replace(":", "")

    def f(x):
        return x and (x.replace("{macl}", mac.lower()).replace("{mac}", mac)
                      .replace("{MAC}", flat).replace("{mac6}", flat[-6:]))
    return svc[0], svc[1], [f(t) for t in svc[2]], f(svc[3])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--name", required=True, help="mDNS host label (without .local)")
    ap.add_argument("--model", help="model for _device-info._tcp, optional friendly name: 'Mac16,12 \"MacBook Air\"'")
    ap.add_argument("--service", action="append", default=[], type=parse_service,
                    help="DNS-SD service: '_type._tcp PORT [\"Instance\"] [k=v;k=v]' (repeatable)")
    ap.add_argument("--upnp-port", type=int, help="port serving the UPnP description")
    ap.add_argument("--upnp-path", default="gatedesc.xml")
    ap.add_argument("--desc", help="local copy of description XML (to read UDN/model)")
    ap.add_argument("--ssdp-server", help="override SSDP SERVER header")
    a = ap.parse_args()

    ip = wait_for_ip()
    name = re.sub(r"[^A-Za-z0-9-]", "-", a.name).strip("-")[:63] or "device"
    model, friendly = split_model(a.model)
    mac = own_mac()
    services = [fill_mac(s, mac) for s in a.service]
    listen_ports([sv[1] for sv in services if sv[0].endswith("._tcp")])
    print("announce: ip=%s mdns=%s.local model=%s services=%s upnp=%s"
          % (ip, name, model, [s[0] for s in services], a.upnp_port), flush=True)

    threads = [threading.Thread(target=mdns_loop, args=(name, ip, model, services, friendly), daemon=True)]
    if a.upnp_port:
        udn, server = "uuid:%s" % uuid.uuid5(uuid.NAMESPACE_DNS, name), "Linux/2.6 UPnP/1.0 %s/1.0" % name
        xml = ""
        if a.desc:
            try:
                xml = open(a.desc, encoding="utf-8", errors="replace").read()
                m = re.search(r"<UDN>\s*(uuid:[^<\s]+)\s*</UDN>", xml)
                udn = m.group(1) if m else udn
                m = re.search(r"<modelName>([^<]+)</modelName>", xml)
                if m:
                    server = "Linux/2.6 UPnP/1.0 %s/1.0" % m.group(1).strip()
            except OSError:
                pass
        if a.ssdp_server:
            server = a.ssdp_server
        threads.append(threading.Thread(
            target=ssdp_loop, args=(ip, a.upnp_port, a.upnp_path, udn, server, ssdp_targets(udn, xml)),
            daemon=True))
    for t in threads:
        t.start()
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    main()
