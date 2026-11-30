import json, html, datetime, re
d=json.load(open("scan_out.json"))


# CVE rule table: (regex over banner-blob, CVE id, CVE summary)
CVE_RULES=[
 (r"App-webs/",            "CVE-2017-7921", "Hikvision improper auth / auth bypass"),
 (r"GoAhead/2\.5",          "CVE-2017-14149", "GoAhead (Embedthis) XSS vulnerability"),
 (r"lighttpd/1\.4\.28",    "CVE-2015-2051", "D-Link DIR-645 HNAP command injection"),
 (r"Router Webserver",     "CVE-2023-1389", "TP-Link Archer AX21 unauth cmd injection"),
 (r"OpenSSH_7\.2\b",        "CVE-2016-6210", "OpenSSH <=7.2 user enumeration"),
 (r"Boa/0\.94\.14rc21",     "CVE-2018-21027", "Boa 0.94.14rc21 partial HTTP request DoS"),
 (r"dropbear_201[0-5]\.|dropbear_2016\.[0-6]\d?\b", "CVE-2016-7406", "Dropbear < 2016.74 format string RCE"),
 (r"miniupnpd/1\.[0-3]\b",   "CVE-2013-0230", "MiniUPnPd < 1.4 SSDP stack overflow"),
 (r"Apache/2\.4\.49\b",     "CVE-2021-41773", "Apache 2.4.49 path traversal / RCE"),
 (r"vsFTPd 2\.3\.4",        "CVE-2011-2523", "vsftpd 2.3.4 backdoor"),
 (r"ProFTPD 1\.3\.5\b",     "CVE-2015-3306", "ProFTPD 1.3.5 mod_copy unauth file copy"),
 (r"MikroTik 6\.(?:[0-3]?\d|4[0-2])(?:\.\d+)*\)", "CVE-2018-14847", "MikroTik RouterOS <=6.42 Winbox file read"),
 (r"OpenSSH_9\.6p1 Ubuntu-3ubuntu13(?!\.)", "CVE-2024-6387", "OpenSSH regreSSHion signal-handler race RCE"),
 (r"nginx/1\.19\.5",                        "CVE-2024-35200", "nginx HTTP/3 QUIC null-ptr deref DoS"),
 (r"OpenSSH_8\.4p1",                        "CVE-2023-38408", "OpenSSH ssh-agent remote code execution"),
]
PORT_SVC={322:"rtsps",990:"ftps",1883:"mqtt",6000:"bambu-lan",8883:"mqtt-tls",58867:"roborock",21:"ftp",631:"ipp",1400:"http/sonos",3000:"webos",7000:"airplay",8001:"http/tizen",8009:"cast",8291:"winbox",9100:"jetdirect",9295:"remoteplay",52869:"upnp-soap",62078:"lockdownd",22:"ssh",23:"telnet",80:"http",81:"http",443:"https",554:"rtsp",
 5000:"http/upnp",6789:"http",8008:"http",8060:"http/ecp",8080:"http",8443:"https",
 8647:"http/upnp",8846:"http",9000:"http",49152:"http/upnp",49153:"http/upnp"}

def banner_for(r):
    parts=[]
    for p in r["ports"]:
        b=r["banners"].get(str(p),{})
        if "raw" in b and b["raw"]:
            parts.append("tcp/%d: %s"%(p,b["raw"]))
        else:
            srv=b.get("server","").strip(); title=b.get("title","").strip()
            seg="tcp/%d:"%p
            if srv: seg+=" Server: %s"%srv
            if title: seg+=(" | " if srv else " ")+title
            if not srv and not title: seg+=" (open, no banner)"
            parts.append(seg)
    return parts

def cve_for(blob):
    hits=[]
    for rx,cid,desc in CVE_RULES:
        if re.search(rx,blob):
            hits.append((cid,desc))
    return hits

rows=[]
n_ports=0; n_cve=0
for r in sorted(d,key=lambda x:[int(o) for o in x["ip"].split(".")]):
    bparts=banner_for(r)
    blob=" ".join(bparts)
    cves=cve_for(blob)
    if r["ports"]: n_ports+=1
    if cves: n_cve+=1
    rows.append((r,bparts,cves))

def esc(s): return html.escape(str(s))

trs=[]
for r,bparts,cves in rows:
    host=esc(r["host"]) if r["host"]!="*" else '<span class="dim">(no hostname)</span>'
    ports_html=" ".join('<span class="port">%d<small>%s</small></span>'%(p,esc(PORT_SVC.get(p,"?"))) for p in r["ports"]) or '<span class="dim">— none —</span>'
    if bparts:
        ban_html="<br>".join('<code>%s</code>'%esc(x) for x in bparts)
    else:
        ban_html='<span class="dim">fingerprint-only (DHCP)</span>'
    if cves:
        cve_html="".join('<span class="cve" title="%s">%s</span><span class="cvedesc">%s</span>'%(esc(dsc),esc(cid),esc(dsc)) for cid,dsc in cves)
        rowcls=' class="vuln"'
    else:
        cve_html='<span class="dim">—</span>'; rowcls=""
    trs.append("<tr%s><td class='host'>%s</td><td class='mono'>%s</td><td class='mono mac'>%s</td><td>%s</td><td class='ban'>%s</td><td class='cvecell'>%s</td></tr>"%(
        rowcls,host,esc(r["ip"]),esc(r["mac"]),ports_html,ban_html,cve_html))

ts=datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
tpl="""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Scan-Target Inventory — HNS Device Lab</title>
<style>
:root{--bg:#0f1419;--panel:#171d26;--line:#263040;--txt:#e4e9f0;--dim:#7a8699;--accent:#4da3ff;--port:#1f6feb22;--portb:#4da3ff;--vuln:#ff5c5c;--vulnbg:#ff5c5c12;--ok:#3fb950}
@media(prefers-color-scheme:light){:root{--bg:#f6f8fa;--panel:#fff;--line:#d8dee4;--txt:#1c2128;--dim:#6a737d;--accent:#0969da;--port:#0969da14;--portb:#0969da;--vuln:#cf222e;--vulnbg:#cf222e0d;--ok:#1a7f37}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--txt);font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
.wrap{max-width:1500px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--dim);margin:0 0 20px;font-size:13px}
.kpis{display:flex;gap:14px;flex-wrap:wrap;margin:0 0 22px}
.kpi{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 18px;min-width:120px}
.kpi .v{font-size:26px;font-weight:700}.kpi .l{color:var(--dim);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.kpi.vulnk .v{color:var(--vuln)}
table{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{position:sticky;top:0;background:var(--panel);font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--dim);z-index:1}
tr:last-child td{border-bottom:none}
tr.vuln{background:var(--vulnbg)}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}.mac{color:var(--dim)}
.host{font-weight:600}
.dim{color:var(--dim)}
.port{display:inline-block;background:var(--port);border:1px solid var(--portb);color:var(--portb);border-radius:6px;padding:1px 7px;margin:1px 3px 1px 0;font-family:ui-monospace,monospace;font-size:12px}
.port small{opacity:.7;margin-left:4px;font-size:10px}
.ban code{display:inline;color:var(--txt);font-family:ui-monospace,monospace;font-size:12px;background:transparent}
.cve{display:inline-block;background:var(--vuln);color:#fff;border-radius:5px;padding:1px 7px;font-family:ui-monospace,monospace;font-size:12px;font-weight:600;margin:1px 6px 1px 0}
.cvedesc{color:var(--dim);font-size:12px}.cvecell{white-space:nowrap}
.cvecell .cvedesc{white-space:normal;display:block;margin-top:2px}
footer{color:var(--dim);font-size:12px;margin-top:16px}
</style></head><body><div class=wrap>
<h1>Scan-Target Inventory &mdash; HNS Device Lab</h1>
<p class=sub>Live data: DHCP leases (router <code>/var/lib/misc/dnsmasq.leases</code>) + network port scan &amp; banner grab. Generated __TS__.</p>
<div class=kpis>
<div class=kpi><div class=v>__TOTAL__</div><div class=l>Devices leased</div></div>
<div class=kpi><div class=v>__NPORTS__</div><div class=l>With open ports</div></div>
<div class=kpi class=vulnk><div class=v>__NCVE__</div><div class=l>CVE-flagged</div></div>
</div>
<table><thead><tr><th>Hostname</th><th>IP</th><th>MAC</th><th>Open ports</th><th>Service banner</th><th>Mapped CVE</th></tr></thead>
<tbody>
__ROWS__
</tbody></table>
<footer>__TOTAL__ devices &middot; scan ports: 21,22,23,80,81,322,443,554,631,990,1400,1883,3000,5000,6000,6789,7000,8001,8008,8009,8060,8080,8291,8443,8647,8846,8883,9000,9100,9295,49152,49153,52869,58867,62078 &middot; CVE map = banner signature</footer>
</div></body></html>"""
out=(tpl.replace("__TS__",esc(ts)).replace("__TOTAL__",str(len(rows)))
 .replace("__NPORTS__",str(n_ports)).replace("__NCVE__",str(n_cve))
 .replace("__ROWS__","\n".join(trs)))
open("dashboard.html","w",encoding="utf-8").write(out)
print("wrote dashboard.html  devices=%d ports=%d cve=%d"%(len(rows),n_ports,n_cve))
