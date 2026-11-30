# lab Device Lab

A lab of **150 simulated home-network devices** (phones, laptops, TVs, speakers, cameras, routers,
NAS, printers, appliances, cars on home Wi-Fi, Wi-Fi SD cards and CVE banner mocks) that appear as
**separate, real devices on your home network**.

It exists to test a **device-fingerprinting and CVE-scan product**: a scanner on the real network
must see each simulated device as its own host, with a realistic MAC vendor, DHCP fingerprint,
hostname, discovery announcements, services and protocol answers. Some devices show
known-vulnerable version banners so vulnerability matching can be tested, but nothing behind them
is exploitable.

| | |
|---|---|
| Devices | 150 (inventory: [DEVICES.md](lab/real-lan/DEVICES.md)) |
| Runs on | One Linux VM (tested: Ubuntu 26.10 in VirtualBox 7.2.22 on Windows 11), wired Ethernet |
| Per device | one Docker container on its own macvlan interface, ~20 MB RAM |
| Version | v1.1 + fingerprint probes + UPnP/Bonjour realism (see [CHANGELOG.md](CHANGELOG.md)) |

---

## Contents

1. [What a scanner sees](#1-what-a-scanner-sees)
2. [Architecture](#2-architecture)
3. [Prerequisites](#3-prerequisites)
4. [One-time setup](#4-one-time-setup)
5. [Start, check and stop](#5-start-check-and-stop)
6. [Features](#6-features)
7. [Testing a scanner](#7-testing-a-scanner)
8. [Configuration](#8-configuration)
9. [Capacity and performance](#9-capacity-and-performance)
10. [Repository layout](#10-repository-layout)
11. [Adding or changing a device](#11-adding-or-changing-a-device)
12. [Tests](#12-tests)
13. [Troubleshooting](#13-troubleshooting)
14. [Security](#14-security)
15. [Limitations and design decisions](#15-limitations-and-design-decisions)
16. [Other modes and documents](#16-other-modes-and-documents)

---

## 1. What a scanner sees

Each device is built from the same layers a real fingerprinting product looks at:

| Layer | What the lab provides | Example |
|---|---|---|
| **MAC address** | Real vendor OUI where known (otherwise a locally-administered `02:…` MAC, marked in the file) | `3C:D9:2B:…` → HP |
| **DHCP fingerprint** | Host name (option 12), client ID, requested-options list (option 55), vendor class (option 60) as the real OS sends them | Windows `MSFT 5.0`, Android `android-dhcp-14`, iOS: none |
| **IP address** | A real lease from **your router's** DHCP server; kept across restarts | `192.168.0.227` |
| **mDNS / DNS-SD (Bonjour)** | `<name>.local`, `_device-info._tcp` model and the services the real device advertises (48 devices), with real instance names and TXT. Joins like a real responder: probes its names, renames on a conflict (`iPhone (2)`), announces, then only answers | `iPhone._companion-link._tcp`, D-Link `_dcp._tcp fw_ver=1.03.03` |
| **SSDP / UPnP** | NOTIFY + M-SEARCH answers (root device, UDN, every device/service type) pointing at a UPnP description XML. Like real devices, the XML has the model; a version is only in the SERVER header where real devices put it | `SERVER: Linux, UPnP/1.0, DIR-645 Ver 1.03` |
| **Open ports and banners** | HTTP servers with real `Server:` headers and titles, SSH banners, open ports | `Server: HP HTTP Server; …` |
| **Protocol probes** | Answers to SNMP, PJL, IPP, RTSP, MQTT, TLS, HTTP, WS-Discovery, ONVIF, NetBIOS/LLMNR the way the real device answers (29 devices) | SNMP `sysDescr`, TLS cert `CN=…`, ONVIF `GetDeviceInformation` |
| **CVE banners** (optional) | Known-vulnerable version strings on 13 cameras/routers plus dedicated CVE mocks | `App-webs/` Hikvision, `OpenSSH_7.2p2` |

Devices only get the layers their real counterpart has: an iPhone sends no DHCP vendor class and
answers no SNMP; a printer answers SNMP, PJL, IPP and WS-Discovery.

---

## 2. Architecture

### Network

```
  phone / PC / scanner (Wi-Fi or LAN) ─┐
                                       ├── home router (DHCP server, e.g. 192.168.0.1)
  other real devices ──────────────────┘          │
                                                  │  wired Ethernet
                                     Windows laptop (host), physical NIC
                                       └─ VirtualBox VM, adapter: Bridged + Promiscuous "Allow All"
                                            └─ Ubuntu, NIC enp0s3 (its own IP on the LAN)
                                                 ├─ macvlan ─ container "hpofficejet9135"  MAC 3C:D9:2B:…  IP .227
                                                 ├─ macvlan ─ container "iphone15pro"      MAC 3C:22:FB:…  IP .x
                                                 ├─ macvlan ─ container "hikvisioncve"     MAC 64:DB:8B:…  IP .20
                                                 └─ … one container per device (150)
```

### System diagram

```mermaid
flowchart TB
    subgraph LAN["Home network"]
        PRI["Primary router 192.168.1.1"]
        SEC["Secondary router 192.168.0.1<br/>DHCP pool .2 - .253, IPv6 pass-through"]
        SCAN["Scanner under test<br/>phone / PC / product"]
        REAL["Real devices"]
        PRI --- SEC
        SEC --- SCAN
        SEC --- REAL
    end

    subgraph HOST["Windows 11 laptop, 16 GB"]
        NIC["Realtek GbE, wired<br/>RSC off"]
        subgraph VM["VirtualBox VM ubuntu-local, 8 GB<br/>Bridged + promiscuous Allow All"]
            ENP["enp0s3 192.168.0.182"]
            SHARE["/mnt/lablab<br/>shared folder lablab"]
            SCRIPTS["start / stop / menu<br/>watchdog, restore service"]
            subgraph DEV["150 Docker containers, one per device"]
                D1["hpofficejet9135<br/>macvlan, own MAC + DHCP IP"]
                D2["iphone15pro<br/>macvlan, own MAC + DHCP IP"]
                D3["... 148 more"]
            end
            SHARE --> SCRIPTS --> DEV
            ENP -. macvlan parent .- DEV
        end
        NIC --- ENP
    end

    SEC ===|"wired Ethernet"| NIC
    SCAN -. "ARP, DHCP, mDNS, SSDP,<br/>port scans, probes" .-> DEV
```

The tested setup has a secondary router behind the primary one; a single router works the same
way. The VM keeps its own address (`192.168.0.182` here) next to the 150 device addresses.

### Starting one device

```mermaid
sequenceDiagram
    autonumber
    participant S as start-real-lan.sh (root)
    participant D as Docker
    participant C as Device container
    participant R as Router DHCP
    participant N as LAN / scanner
    S->>D: docker run lablab/device:slim --network none, label lablab=1
    S->>S: ip link add macvlan on enp0s3, device MAC
    S->>C: move link in as eth0, copy startup.sh, announce.py, probes.py, cert
    C->>R: DHCPDISCOVER with hostname, opt 55, opt 60 like the real OS
    R-->>C: lease, same IP as last time
    C->>C: start services and banners, probes.py in background
    C->>N: mDNS and SSDP announcements via announce.py
    N->>C: scans and probes
    C-->>N: replies like the real device
    S->>S: write run log and history.jsonl
```

### Lifecycle: boot, restore, watchdog

```mermaid
stateDiagram-v2
    [*] --> Boot: VM starts
    Boot --> Restore: lablab-restore.service
    Restore --> Done: no leftover containers
    Restore --> WaitLink: leftovers, no default route yet
    WaitLink --> Recreate: link up within 120 s
    WaitLink --> Kept: still no link, devices kept for a manual --restore
    Restore --> Recreate: leftovers and link up
    Recreate --> Running: each leftover removed just before it is recreated
    Running --> Watchdog: every 10 min
    Watchdog --> Running: self-test OK, or up to 10 failing devices restarted
    Running --> Stopped: stop-real-lan.sh, leases kept unless --release
    Running --> Boot: reboot or crash, running set remembered
    Stopped --> Running: start-real-lan.sh
    Done --> Running: start-real-lan.sh
```

- **macvlan** gives every container its own MAC on the physical network, so the router and every
  scanner see a separate host. Port-forwarding was tried first and failed: scanners saw only one
  device (the laptop).
- This needs **Linux** and **wired Ethernet**. Wi-Fi client mode drops frames from extra MACs, and
  Docker Desktop on Windows/macOS can't bridge containers to the LAN.
- The VM itself **cannot reach its own macvlan children** (a kernel macvlan property). Scan from
  another device, or from another lab container (they can reach each other).

### Inside the VM

```
 /mnt/lablab  (VirtualBox shared folder "lablab" → lab/ on Windows)
   <device>.startup ──┐            one file per device: MAC, DHCP fingerprint, services,
   lab.conf           │            "# mdns-…", "# upnp:", "# probe:" directive lines
                      ▼
   real-lan/start-real-lan.sh  (root)
     for each device:
       1. docker run lablab/device:slim   (--network none, labels lablab=1, lablab.cve, lablab.probes)
       2. ip link add … type macvlan  → move into the container as eth0, with the device MAC
       3. copy in: startup.sh (weak creds stripped), announce.py, probes.py (+ TLS cert), cvebanner.py
       4. in the container: startup.sh (dhclient → router lease, services)
                            probes.py   (protocol answers, background)
                            announce.py (mDNS + SSDP, foreground)
     then: wait for leases, print status, write run log + history

 /var/log/lablab/start-*.log, watchdog.log      per-run logs
 /var/lib/lablab/history.jsonl                  one JSON line per start/stop
 /var/lib/lablab/certs/<device>.pem             per-device TLS cert, reused across restarts
 lablab-restore.service                         boot: bring back the devices that were running
 lablab-watchdog.timer                          every 10 min: self-test, restart failing devices
```

### Components

| Component | Role |
|---|---|
| `start-real-lan.sh` / `stop-real-lan.sh` | Start (count, all, list, scenario, restore, shard) and stop devices; stop keeps DHCP leases |
| `lablab-menu.sh` | Terminal menu (arrow keys) over all common tasks |
| `announce.py` | Per-device mDNS responder (RFC 6762: probe + rename on conflict, announce, NSEC, reverse PTR, known-answer suppression; A, model, DNS-SD services; listens on advertised ports) and SSDP responder |
| `probes.py` | Per-device protocol answers (SNMP, PJL, IPP, RTSP, MQTT, TLS, HTTP, WSD, ONVIF, NetBIOS/LLMNR) |
| `cvebanner.py` + `cve-profile.conf` + `cve-upnp/` | Banner-only vulnerable version strings (`--cve`): HTTP/SSH banners, or a UPnP description + SSDP (`upnp` entries) |
| `selftest-real-lan.sh` + `selftest.py` | Checks every device from a probe container on the LAN: IP, ping, ports, mDNS |
| `watchdog.sh` | Self-test + restart failing devices (max 10 per round) |
| `export-inventory.sh` + `compare_scan.py` | Ground truth of what's running, and scoring a scanner's export against it |
| `image/Dockerfile`, `build-image.sh` | Slim device image `lablab/device:slim` (~200 MB, Debian slim + dhclient + python3) |
| `setup-vm.sh`, `install-service.sh`, `harden-vm.sh` | VM setup, boot/watchdog services, SSH key-only |

All helpers are **Python stdlib / bash only**: no extra packages inside the devices.

---

## 3. Prerequisites

### Hardware and host

| Item | Requirement | Notes |
|---|---|---|
| Host | Windows 11 (tested) or any OS that runs VirtualBox; or a native Linux machine | VirtualBox on Hyper-V works (tested) |
| RAM | **16 GB** host, **8 GB for the VM** to run all 150 devices | ~20 MB per device; 6 GB ran out of memory at ~150 devices. Fewer devices need less (50 devices: 4 GB) |
| CPU | **4–6 vCPUs** for the VM for 150 devices (6 tested); 2 are enough for ~30 | Starting 150 devices pushes load to ~75 for a while |
| Network | **Wired Ethernet** to the router | Wi-Fi will not work: Wi-Fi client mode drops frames from the extra MACs |
| Disk | ~25 GB for the VM (Docker image ~820 MB, slim image ~200 MB) | |
| Power | Laptop set to **not sleep** while testing | Sleep suspends the VM; devices come back on wake (boot service) |

### Software

| Where | What |
|---|---|
| Windows | VirtualBox 7.x **with the bridged networking driver** installed |
| Windows | **RSC off** on the Ethernet NIC: `Disable-NetAdapterRsc -Name Ethernet` (PowerShell, admin). Otherwise VM internet drops to ~20 KB/s |
| VM | Ubuntu (26.10 tested; 24.04 LTS should work), user with sudo |
| VM | Docker, `iproute2`, `python3`, `openssl`, `whiptail` (menu), VirtualBox Guest Additions for the shared folder. `setup-vm.sh` installs these and raises the inotify limit (the default 128 is too low for 150 containers) |
| Windows (optional) | Git (to clone/update the repo), an SSH client (built into Windows 10/11) |
| Test device | The scanner under test, on **another** machine or phone on the same LAN (the VM can't see its own devices). For mDNS from Windows, the network profile must be **Private** |

### Router

- DHCP enabled, with a **pool large enough**: 150 lab devices + your real devices + reserve.
  The tested setup uses `192.168.0.2 – 192.168.0.253`. `start-real-lan.sh` warns before it uses
  up addresses (`POOL_*` in `lablab.conf`).
- No MAC filtering / client limit that blocks new devices.
- Multicast passes between wired clients (mDNS 224.0.0.251:5353 and SSDP 239.255.255.250:1900);
  no "multicast/IGMP filtering" or client isolation on the lab segment, or Bonjour/UPnP discovery
  won't reach the scanner.
- Recommended: a guest network or VLAN for the lab (see [Security](#14-security)).

---

## 4. One-time setup

Full step-by-step: [GUIDE.md](lab/real-lan/GUIDE.md) Parts 2–4.
Short version: [QUICKSTART.md](lab/real-lan/QUICKSTART.md).

0. **Get the project** onto the Windows host, e.g. `git clone <repo-url>` (or copy the folder) to
   `Documents\lab-Device-Lab`. The VM only needs the `lab` subfolder,
   through the shared folder below.
1. **Windows:** install VirtualBox with the bridge driver; turn RSC off (above).
2. **Router:** widen the DHCP pool; check multicast isn't filtered.
3. **Create the VM** (Ubuntu), then in VirtualBox:
   - Network adapter: **Bridged** on the wired NIC, **Promiscuous mode: Allow All**
   - Shared folder: name `lablab` → the `lab` folder of this repo, auto-mount
   - RAM: 8 GB and 4–6 CPUs (VM must be off: `VBoxManage modifyvm <vm> --memory 8192 --cpus 6`)
4. **Inside the VM**, one command (safe to re-run):
   ```bash
   sudo bash /mnt/lablab/real-lan/setup-vm.sh --watchdog
   ```
   It installs Docker, Guest Additions, the slim image, the boot-restore service and the watchdog.
   If it asks to insert the Guest Additions CD or reboot, do that and run it again.
5. Optional: SSH from Windows with a key, then `sudo bash harden-vm.sh` (key-only SSH).
6. Optional: `bash lablab-menu.sh --install-launcher` adds "lab Device Lab" to the VM's app menu.
7. **Verify the setup** (in the VM):
   ```bash
   ls /mnt/lablab/real-lan/start-real-lan.sh               # shared folder is mounted
   docker info >/dev/null && echo docker ok                 # Docker runs
   bash /mnt/lablab/real-lan/tests/run-tests.sh             # offline checks: ALL CHECKS PASSED
   sudo bash /mnt/lablab/real-lan/start-real-lan.sh --only "iphone16 hpofficejet9135 dlinkdir645"
   sudo bash /mnt/lablab/real-lan/selftest-real-lan.sh       # each device: IP, PING, MDNS, PORTS ok
   ```
   Then check from your phone or scanner that the 3 devices appear as separate hosts with their
   own vendor and name. If they don't, see [Troubleshooting](#13-troubleshooting) (cable, RSC,
   bridge driver, promiscuous mode, DHCP pool).

**Setup checklist**

| ✓ | Item |
|---|---|
| ☐ | Wired Ethernet connected (`ipconfig` must not say "Media disconnected") |
| ☐ | VirtualBox bridge driver installed; RSC off on the Ethernet NIC |
| ☐ | VM: bridged on the wired NIC, promiscuous **Allow All**, 8 GB RAM, 4–6 CPUs |
| ☐ | Shared folder `lablab` → `lab`, visible at `/mnt/lablab` |
| ☐ | `setup-vm.sh --watchdog` ran to the end |
| ☐ | Router DHCP pool ≥ 150 + your own devices; multicast not filtered |
| ☐ | `run-tests.sh` passes; a 3-device start passes the self-test |

---

## 5. Start, check and stop

All commands run **in the VM**:

```bash
cd /mnt/lablab/real-lan
```

### Easiest: the menu

```bash
sudo bash lablab-menu.sh
```

```
 ┌──────────────────── lab Device Lab ────────────────────┐
 │ Devices running: 150 of 150        (arrow keys + Enter) │
 │   1  Show devices (name, MAC, IP, CVE)                  │
 │   2  Start more devices (choose how many)               │
 │   3  Start a scenario (preset device set)               │
 │   4  Stop selected devices                              │
 │   5  Stop all devices                                   │
 │   6  Self-test all running devices                      │
 │   7  Export inventory (ground truth, for scanner tests) │
 │   8  Logs and history                                   │
 └─────────────────────────────────────────────────────────┘
```

### Commands

| Task | Command |
|---|---|
| Start, **asks how many** | `sudo bash start-real-lan.sh` |
| Start N more | `sudo bash start-real-lan.sh --count 20` |
| Start all | `sudo bash start-real-lan.sh --all` |
| Start specific devices | `sudo bash start-real-lan.sh --only "iphone17pro hpofficejet9135"` |
| Start a scenario | `sudo bash start-real-lan.sh --scenario smart-home-20` (`--list-scenarios`) |
| CVE banners on / off | add `--cve` / `--no-cve` |
| Without protocol probes | add `--no-probes` |
| Device table (MAC, IP, CVE) | `sudo bash status-real-lan.sh` |
| Self-test | `sudo bash selftest-real-lan.sh` |
| Stop all (keep IPs) | `sudo bash stop-real-lan.sh` |
| Stop some | `sudo bash stop-real-lan.sh iphone dcs930l` |
| Stop and free IPs | `sudo bash stop-real-lan.sh --release` |
| Restart all (keep IPs) | `sudo bash stop-real-lan.sh && sudo bash start-real-lan.sh --all --no-cve` |
| Shell in a device | `sudo docker exec -it <name> bash` |
| Device logs | `sudo docker exec <name> cat /var/log/startup.log /var/log/announce.log /var/log/probes.log` |

Runs **add up**: already-running devices are never restarted; a run only starts devices that are
not running yet.

Then scan **from another device** (phone with Fing, the router's client list, `nmap -sn
192.168.0.0/24` from Windows, or your product).

---

## 6. Features

### Scenarios
Preset device sets in `real-lan/scenarios/*.list`: `smart-home-20`, `apple-home`,
`apartment-50`, `appliances-and-cars`, `base-50`, `vulnerable-office`. Add your own: a text file
with `# description: …` on the first line and one device name per line.

### CVE profile (banner-only)
`--cve` makes the devices listed in `cve-profile.conf` (13 cameras/routers) also show a
known-vulnerable version banner; they start first. There are also dedicated CVE mock devices
(e.g. `hikvisioncve`, `opensshold`). Only the version string is exposed; nothing is exploitable.

A profile entry with proto `upnp` (today: `decox55`, miniupnpd 1.0) serves
`real-lan/cve-upnp/<device>/<name>.xml` as the UPnP description with the banner as SERVER header,
and SSDP points at it.

### UPnP and Bonjour: what a scanner can read (realistic on purpose)
9 CVE mocks send SSDP and serve a UPnP description (`realteksdk`, `dlinkdir645`, `netgearr6250`,
`tplinkarcher`, `qnapts251`, `zyxelnas326`, `hikvisioncve`, `wdmybooklive`, `asusrtn12`).
Like the real devices (checked against captures and the real router on the LAN), `modelNumber`
is the model, never the firmware. A version shows only where real devices put it:

| Where | Devices |
|---|---|
| SSDP `SERVER` header | D-Link `DIR-645 Ver 1.03`, ASUS / Deco `miniupnpd/1.0`, WD `TwonkyMediaServer/5.1.9` |
| Bonjour TXT | D-Link cameras `_dcp._tcp fw_ver=…`, QNAP `_qdiscover._tcp fwVer=4.5.4`, Shelly `ver=`, Synology `version_build=` |
| Nowhere in UPnP/Bonjour | Hikvision, NETGEAR, QNAP (UPnP), Zyxel, Realtek: the CVE comes from the HTTP/SSH/FTP banner |

So a scanner has to combine UPnP/Bonjour (model) with the banners (version), as on a real network.
Bonjour values come from a real capture (`captures/cic_result_46devices.txt`, git-ignored, never pushed) where
it covers the device (Hikvision, D-Link cameras, HP printer layout, Sonos, PS4, Mi TV); the rest
are best guesses, marked `# Bonjour: best guess` in each `.startup` file.

### Fingerprint probes
`# probe: KIND key=value;…` lines in a device's `.startup` file make `probes.py` answer that
protocol like the real device. Example (`hpofficejet9135.startup`):

```
# probe: snmp community=public;sysDescr=HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM 2412A;sysObjectID=1.3.6.1.4.1.11.2.3.9.1;sysName=HP-OfficeJet-Pro-9135e
# probe: pjl id=HP OfficeJet Pro 9130b series;firmware=2412A
# probe: wsd types=wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType;xaddrs=http://{ip}:3911/
```

| Kind | Port | Answers |
|---|---|---|
| `snmp` | udp/161 | v1/v2c system group, `ifPhysAddress`, extra OIDs; silent on a wrong community |
| `pjl` | tcp/9100 | `@PJL INFO ID/STATUS/CONFIG` |
| `ipp` | tcp/631 | Get-Printer-Attributes: make/model, IEEE-1284 device ID, firmware, UUID |
| `rtsp` | tcp/554 | `OPTIONS` + `Server:`; `DESCRIBE` → 401 with the auth realm |
| `mqtt` | tcp/1883, 8883 | CONNACK "not authorized" (`tls=1` for 8883) |
| `tls` | tcp/443 etc. | TLS with a per-device certificate (CN/O like the real one), then HTTP |
| `http` | tcp/80 etc. | `Server:`, title, status, redirect, auth realm |
| `wsd` | udp/3702 | WS-Discovery Hello / ProbeMatches (ONVIF cameras, WSD printers, Samba NAS) |
| `onvif` | tcp | `GetSystemDateAndTime`, `GetDeviceInformation` (or "not authorized") |
| `netbios` | udp/137 (+5355) | NetBIOS name + node status; `llmnr=1` adds LLMNR |

29 devices have probes (printers, NAS, cameras, routers, Cast/Sonos/TVs, Windows PC, MQTT devices).
Details: [GUIDE.md §5.8](lab/real-lan/GUIDE.md).

### Persistence and self-repair
- **Stop keeps leases:** devices get the same IP next start (`--release` to free them).
- **Restore after reboot:** `lablab-restore.service` brings back the devices that were running.
  A reboot during a long restore loses nothing (each leftover is removed only just before it
  is recreated). If the Ethernet link is not up yet at boot, it waits up to 120 s; with nothing to
  restore it exits cleanly.
- **Watchdog:** every 10 minutes a self-test checks IP, ping, TCP ports (incl. probe ports) and
  mDNS; failing devices are restarted with the same MAC, IP and CVE setting. If more than 10 fail
  at once it only logs (that points at the network, not the devices).

### Shards (more than one VM)
`--shard 1/2` on VM 1 and `--shard 2/2` on VM 2 split the devices between VMs.

---

## 7. Testing a scanner

```mermaid
flowchart LR
    LAB["Running lab devices"] --> INV["export-inventory.sh<br/>inventory JSON + CSV<br/>ground truth"]
    LAB --> SCN["Scanner under test<br/>nmap XML / Fing CSV"]
    INV --> CMP["compare_scan.py"]
    SCN --> CMP
    CMP --> REP["report.md<br/>per device: found, named, CVE flagged<br/>plus non-lab hosts"]
```

```bash
# 1. ground truth: what is running right now (JSON + CSV)
sudo bash export-inventory.sh -o /mnt/lablab/results

# 2. scan from another device and export the result
#    nmap: nmap -sV -O -oX scan.xml 192.168.0.0/24     Fing: CSV export

# 3. score the scanner against the ground truth
python3 compare_scan.py /mnt/lablab/results/inventory-*.json scan.xml --report /mnt/lablab/results/report.md
```

Measure the effect of a layer by scanning twice, e.g. once after `start-real-lan.sh --no-probes`
and once with probes, and comparing the two reports.

---

## 8. Configuration

`real-lan/lablab.conf` (shell syntax; command-line flags override it):

| Setting | Default | Meaning |
|---|---|---|
| `IFACE` | empty = NIC of the default route | Parent NIC for macvlan (e.g. `enp0s3`) |
| `DELAY` | `1` | Seconds between device starts (keeps the router's DHCP server happy) |
| `IMAGE` | empty = `lablab/device:slim` if built | Device image |
| `CVE` | empty = ask | `1` always on, `0` always off |
| `POOL_START`, `POOL_END` | `192.168.0.2`, `192.168.0.253` | Router DHCP pool, for the free-address check |
| `POOL_RESERVE` | `20` | Addresses to keep free for real devices |

---

## 9. Capacity and performance

Measured on the tested setup (2 vCPU, 8 GB VM):

| Metric | Value |
|---|---|
| Memory per device | ~13.5 MB (all 150: ~2 GB); probes add ~400 MB in total |
| Free memory with all 150 + probes | ~2.8 GB of 7.4 GB |
| Start all 150 | ~7 minutes (1 s apart, then DHCP wait) |
| Restore at boot | slower, up to ~30 minutes for 150 |
| Self-test of 150 | ~3 minutes |
| DHCP addresses | one per device; the start script checks the pool first |

The VM has no swap: if memory runs out, systemd services crash and the VM's own IP stops
answering. Keep the VM at 8 GB for 150 devices, or start fewer.

---

## 10. Repository layout

```
lab-Device-Lab/
├── README.md                this file
├── CHANGELOG.md             what changed per version
├── HISTORY.md               why things are the way they are; environment quirks; open items
├── captures/                real device captures (git-ignored, private)
└── lab/                     the lab (shared into the VM as /mnt/lablab)
    ├── <device>.startup     150 device definitions (+ router.startup for Kathará mode)
    ├── lab.conf             Kathará lab definition / device order
    ├── gen_dashboard.py …   Kathará-mode helpers (scan + dashboard)
    ├── results/             scan results / inventories
    └── real-lan/            real-network mode
        ├── start-real-lan.sh, stop-real-lan.sh, status-real-lan.sh, lablab-menu.sh
        ├── announce.py, probes.py, cvebanner.py, cve-profile.conf
        ├── selftest-real-lan.sh, selftest.py, watchdog.sh
        ├── export-inventory.sh, compare_scan.py
        ├── setup-vm.sh, install-service.sh, harden-vm.sh, build-image.sh, image/Dockerfile
        ├── lablab.conf, scenarios/*.list
        ├── gen_device_list.py → DEVICES.md
        ├── GUIDE.md, QUICKSTART.md, README.md
        └── tests/  run-tests.sh, test_lab.py, test_probes.py, test_menu.sh
```

---

## 11. Adding or changing a device

1. Copy a similar `<device>.startup` and give it a new name (container name = device name).
2. Set a unique MAC (real vendor OUI if known), the DHCP host name, options and vendor class the
   real OS sends, and its services.
3. Optional directive lines: `# mdns-model:`, `# mdns-service: _type._tcp PORT k=v;…`,
   `# upnp: …`, `# probe: KIND k=v;…`.
4. Add it to `lab.conf`, regenerate `DEVICES.md` (`python3 gen_device_list.py`), run the tests.
5. Start it: `sudo bash start-real-lan.sh --only <name>`.

Details: [GUIDE.md Part 7](lab/real-lan/GUIDE.md).

---

## 12. Tests

```bash
bash /mnt/lablab/real-lan/tests/run-tests.sh
```

Offline, no root or devices needed: bash syntax of all scripts and device files, shellcheck,
70 Python unit tests (lab consistency: unique MACs, scenarios, CVE profile, UPnP descriptions, probe lines parse and
don't clash with real listeners; announce (mDNS probe/NSEC/known-answer, SSDP targets), self-test, compare, and 48 protocol tests for
`probes.py`), and 25 menu checks with stubbed `whiptail`/`docker`.

Live checks: `selftest-real-lan.sh` (or menu 6), and the watchdog log.

---

## 13. Troubleshooting

| Symptom | Fix |
|---|---|
| VM internet very slow (KB/s) | RSC on the Windows NIC: `Disable-NetAdapterRsc -Name Ethernet` |
| Bridged adapter list empty | VirtualBox bridge driver missing (reinstall with it) |
| Devices show `<no lease>` | DHCP pool full or router client limit / MAC filter |
| Devices not visible from the phone | Laptop on Wi-Fi instead of Ethernet; promiscuous not "Allow All"; scanning from the VM itself |
| VM running but unreachable (ping: "Destination host unreachable") | Ethernet cable unplugged: `ipconfig` shows "Media disconnected". The VM bridges only on the wired NIC |
| `lablab-restore.service` failed: `parent interface not found` | Booted without a link. Plug in the cable, then `sudo bash start-real-lan.sh --restore` |
| containerd logs `failed to create inotify fd: too many open files` | inotify limit 128 < number of containers: `sudo bash setup-vm.sh` (sets 1024) |
| VM's own IP stops answering with many devices | Out of memory: give the VM 8 GB or start fewer |
| `/mnt/lablab` empty | `sudo mount -t vboxsf lablab /mnt/lablab`; check Guest Additions |
| `Permission denied` on `./script.sh` | Shared folders drop the exec bit: use `sudo bash script.sh` |
| A probe doesn't answer | `sudo docker exec <name> cat /var/log/probes.log` |

More: [GUIDE.md Part 8](lab/real-lan/GUIDE.md). Environment quirks: [HISTORY.md](HISTORY.md).

---

## 14. Security

- Every device is reachable by **everyone on your network**. Run the lab only on a network you control.
- **Weak credentials are removed by default** (`admin/admin`, telnet). `--allow-weak-creds` brings
  them back; only use it on an isolated network.
- **CVE devices and probes are banner-only:** they expose identity and version strings, never a
  working vulnerable service.
- Put the lab on a **guest network / VLAN** if your router supports it, especially with `--cve`.
- With IPv6 pass-through on the router, check that the primary router blocks incoming IPv6.
- SSH to the VM key-only (`harden-vm.sh`); change the VM password from any simple default.
- Don't commit secrets (`.claude/settings.json` is git-ignored).

---

## 15. Limitations and design decisions

- **Not emulated:** TCP/IP stack / TTL OS fingerprints, background traffic or device behaviour,
  random-MAC mode, per-device IPv6. These were deliberately left out (see [HISTORY.md](HISTORY.md)).
- Some probe values (firmware strings, certificate subjects, RTSP realms) are best guesses, not
  captures from real devices. Replace them with real captures when available.
- Not covered by `probes.py`: TLS-PSK (Bosch Home Connect), different HTTP replies per path,
  RTSP over TLS.
- The VM can't scan its own devices (macvlan). Scan from another host or a lab container.

Design decisions and their reasons: [HISTORY.md](HISTORY.md).

---

## 16. Other modes and documents

- **Kathará mode** (all devices in an emulated network on one machine, not on the real LAN):
  [lab/README.md](lab/README.md).
- [QUICKSTART.md](lab/real-lan/QUICKSTART.md): one-page quick start
- [GUIDE.md](lab/real-lan/GUIDE.md): full setup and run guide
- [DEVICES.md](lab/real-lan/DEVICES.md): all 150 devices with MAC, hostname, services
- [CHANGELOG.md](CHANGELOG.md) · [HISTORY.md](HISTORY.md)

**Origin:** started from the SIT IoT Lab reference (IMUNES); its 50 devices are the lab's "base
devices", ported to Kathará and then to real-LAN mode, and extended to 150.
