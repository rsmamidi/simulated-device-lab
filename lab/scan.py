import socket, subprocess, json, re
PORTS=[21,22,23,80,81,322,443,554,631,990,1400,1883,3000,5000,6000,6789,7000,8001,8008,8009,8060,8080,8291,8443,8647,8846,8883,9000,9100,9295,49152,49153,52869,58867,62078]
leases=open("/var/lib/misc/dnsmasq.leases").read().splitlines()
rows=[]
def probe(ip,port,timeout=1.0):
    try:
        s=socket.socket(); s.settimeout(timeout); s.connect((ip,port)); 
    except Exception:
        return None
    banner=""
    try:
        s.settimeout(1.0)
        # try read raw banner first (ssh/telnet send one)
        s.sendall(b"\r\n")
        data=s.recv(256)
        banner=data.decode("latin1","replace").strip()
    except Exception:
        banner=""
    finally:
        s.close()
    return banner

def http_grab(ip,port):
    url="http://%s:%d/"%(ip,port)
    try:
        out=subprocess.run(["curl","-s","-I","--max-time","3",url],capture_output=True,text=True).stdout
    except Exception:
        out=""
    srv=""
    m=re.search(r"(?im)^Server:\s*(.+)$",out)
    if m: srv=m.group(1).strip()
    title=""
    try:
        body=subprocess.run(["curl","-s","--max-time","3",url],capture_output=True,text=True).stdout
        mt=re.search(r"(?is)<title>(.*?)</title>",body)
        if mt: title=re.sub(r"\s+"," ",mt.group(1)).strip()
        else:
            mt=re.search(r"(?is)<body>(.*?)</body>",body)
            if mt: title=re.sub(r"\s+"," ",mt.group(1)).strip()[:80]
    except Exception:
        pass
    return srv,title

for ln in leases:
    p=ln.split()
    if len(p)<4: continue
    mac=p[1]; ip=p[2]; host=p[3]
    openp=[]; banners={}
    for port in PORTS:
        b=probe(ip,port)
        if b is None: continue
        openp.append(port)
        if port in (80,81,443,1400,5000,7000,8001,8008,8080,8443,9000):
            srv,title=http_grab(ip,port)
            banners[port]={"server":srv,"title":title}
        else:
            banners[port]={"raw":b}
    rows.append({"host":host,"ip":ip,"mac":mac,"ports":openp,"banners":banners})
print(json.dumps(rows))
