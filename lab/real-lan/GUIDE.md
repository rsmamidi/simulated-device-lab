# HNS Device Lab on a real network: setup and run guide

*HNS Device Lab started from the SIT IoT Lab reference and has since been extended. Lab containers carry the Docker label `hnslab=1`. The VirtualBox shared folder is
`hnslab` (mounted at `/mnt/hnslab`).*

This lab runs **150 simulated devices**: phones, IoT, appliances, cars, Wi-Fi SD cards and
CVE banner mocks. Each one appears as a **separate device on your real network**. Scan the
network with Fing, the router's client list or nmap, and every device shows up with:

- its own **MAC address** (real vendor prefix where known)
- its own **IP address**, leased by your router's DHCP, with the device's DHCP fingerprint and hostname
- its typical **services**, such as HTTP, UPnP/SSDP, mDNS names, models and services, and open ports

Full device list: [DEVICES.md](DEVICES.md).

```
 phone / PC (Wi-Fi) ─┐
                     ├── home router (DHCP) ── Ethernet ── Windows laptop (Realtek NIC)
 other real devices ─┘                                      └─ VirtualBox, bridged adapter
                                                               └─ Ubuntu VM, enp0s3
                                                                  ├─ macvlan → iphone15pro  3C:22:FB:…
                                                                  ├─ macvlan → dysonpurifier C8:FF:77:…
                                                                  └─ … one container per device
```

Tested on: Windows 11 host, VirtualBox 7.2.22, an Ubuntu 26.10 guest, a TP-Link router, and a
wired Realtek GbE NIC. Any recent Ubuntu (e.g. 24.04 LTS) should also work, but I haven't tested it.

---

## Part 1: Requirements

| Item | Requirement | Why |
|---|---|---|
| Network link | **Wired Ethernet** from laptop to router | Wi-Fi client mode drops frames from extra MAC addresses, so devices would not appear |
| Hypervisor | VirtualBox 7.x (with the *Bridged Networking* driver) | Bridges the VM onto the physical LAN |
| VM RAM | **8 GB** for all 150 devices (6 GB ran out of memory at ~150) | ~20 MB per device + OS |
| VM CPUs | **4–6** for 150 devices (6 tested); 2 for ~30 | Starting 150 devices pushes the load to ~75 for a while |
| VM disk | 25 GB | Docker image ~820 MB |
| Router DHCP pool | **≥ 160 free addresses** | One lease per device, plus your real devices |
| BIOS | Virtualization (VT-x / AMD-V) on | Already on if Docker Desktop / WSL2 runs |
| Router multicast | mDNS (224.0.0.251) and SSDP (239.255.255.250) pass between wired clients | Otherwise Bonjour/UPnP discovery never reaches the scanner |
| Scanner | On **another** machine or phone on the same LAN | The VM cannot see its own macvlan devices |

---

## Part 2: Windows host setup (one time)

Run these in an **Administrator** PowerShell or Git Bash.

### 2.1 Check that the VirtualBox bridge driver is installed

```powershell
& "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe" list bridgedifs
```

If this prints nothing (and the *Bridged Adapter → Name* dropdown is empty), install the driver:

```powershell
netcfg -v -l "C:\Program Files\Oracle\VirtualBox\drivers\network\netlwf\VBoxNetLwf.inf" -c s -i oracle_VBoxNetLwf
```

Your Ethernet connection drops for a few seconds while it installs.

### 2.2 Turn off Receive Segment Coalescing on the Ethernet NIC

Without this, the VM's internet runs at **~20 KB/s**: the Realtek NIC merges packets into frames
larger than 1500 bytes, and the VM's emulated network card drops them.

```powershell
Disable-NetAdapterRsc -Name Ethernet
Get-NetAdapterRsc -Name Ethernet        # IPv4Enabled / IPv6Enabled should be False
```

Undo with `Enable-NetAdapterRsc -Name Ethernet`. The setting survives reboots.

---

## Part 3: Router setup (one time)

On the router's admin page (e.g. http://192.168.0.1), open **DHCP Server**:

| Field | Set to |
|---|---|
| IP Address Pool | **192.168.0.2 – 192.168.0.253** (252 addresses) |
| Subnet mask / Gateway | unchanged (255.255.255.0 / 192.168.0.1) |

Optional: **IPv6 → Pass-Through** (bridge) mode on a secondary router, if the primary router has IPv6.

---

## Part 4: Create the VM

### 4.1 Create and install

1. VirtualBox → **New** → Ubuntu (64-bit). Give it 2+ CPUs, **8 GB RAM**, a 25 GB disk.
2. Install Ubuntu (Desktop or Server). Create the user (examples below use `rmamidi`).

### 4.2 VM settings

Power the VM **off**, then run in PowerShell on Windows (replace `ubuntu-local` with your VM name
and the folder path with your copy of the `lab` folder):

```powershell
$VBM = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$VM  = "ubuntu-local"

# Bridged network on the wired NIC, accept frames for all device MACs
& $VBM modifyvm $VM --nic1 bridged --bridgeadapter1 "Realtek PCIe GbE Family Controller" `
                    --nicpromisc1 allow-all --cableconnected1 on

# Shared folder: the lab files appear at /mnt/hnslab inside the VM
& $VBM sharedfolder add $VM --name hnslab `
       --hostpath "C:\path\to\HNS-Device-Lab\lab" `
       --automount --auto-mount-point /mnt/hnslab

# Copy-paste and drag-and-drop between Windows and the VM
& $VBM modifyvm $VM --clipboard-mode bidirectional --drag-and-drop bidirectional

# RAM: 8 GB for all 150 devices (6 GB runs out of memory at ~150; VM must be off)
& $VBM modifyvm $VM --memory 8192
```

Replace `Realtek PCIe GbE Family Controller` with your NIC's name from `list bridgedifs`.

If the folder is in OneDrive, right-click it → **Always keep on this device**. Otherwise the VM
can't read files that exist only online.

> **Shortcut:** steps 4.3–4.5, plus the image and services from Part 5, are automated:
> `sudo bash /mnt/hnslab/real-lan/setup-vm.sh --watchdog` (add `--harden` for key-only SSH).
> It's safe to run again. It prints `[TODO]` for anything you still need to do, such as inserting
> the Guest Additions CD. The manual steps below are kept for reference.

### 4.3 Inside the VM (console, first boot)

```bash
# SSH, so you can work from Windows Terminal (copy-paste just works there)
sudo apt update
sudo apt install -y openssh-server docker.io
sudo systemctl enable --now ssh docker
sudo usermod -aG docker,vboxsf $USER
ip -4 addr show            # note the VM's IP, e.g. 192.168.0.182 (must be from your router)
```

### 4.4 VirtualBox Guest Additions (shared folder + clipboard)

Use the **official** Guest Additions, not Ubuntu's `virtualbox-guest-*` packages, which conflict
with them:

```bash
sudo apt remove -y virtualbox-guest-utils virtualbox-guest-x11   # if installed
sudo apt install -y build-essential linux-headers-$(uname -r)
```

VirtualBox VM window → **Devices → Insert Guest Additions CD image**, then:

```bash
sudo sh /run/media/$USER/VBox_GAs_*/VBoxLinuxAdditions.run --nox11 -- --force
#  "cannot reload kernel modules ... still in use" is expected; the reboot below fixes it
sudo reboot
```

On Ubuntu Desktop with Wayland, if copy-paste still doesn't work, choose **"Ubuntu on Xorg"**
(the gear icon on the login screen).

### 4.5 Verify the VM

```bash
lsmod | grep vbox                    # vboxguest, vboxsf
ls /mnt/hnslab/real-lan              # start-real-lan.sh, announce.py, ...
docker --version
ip -br addr show enp0s3              # IPv4 from your router (192.168.0.x)
sudo docker pull kathara/base:latest # ~820 MB, one time
```

Speed check: `wget -O /dev/null https://speed.cloudflare.com/__down?bytes=50000000` should show
MB/s. If it shows KB/s, go back to step 2.2.

### 4.6 SSH from Windows (optional)

```powershell
ssh rmamidi@192.168.0.182
# key-based login:
type $env:USERPROFILE\.ssh\id_ed25519.pub | ssh rmamidi@192.168.0.182 "mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys"
```

---

## Part 5: Start, check and stop the lab

All commands run **inside the VM** (console or SSH):

```bash
cd /mnt/hnslab/real-lan
```

### 5.0 Terminal menu (easiest)

```bash
sudo bash hnslab-menu.sh                   # arrow keys + Enter, Esc = back / exit
bash hnslab-menu.sh --install-launcher     # once: adds "HNS Device Lab" to the app menu and desktop
```

| Menu entry | Runs |
|---|---|
| 1 Show devices | `status-real-lan.sh` (scrollable) |
| 2 Start more devices | asks how many, then CVE profile yes/no → `start-real-lan.sh --count N --cve/--no-cve` |
| 3 Start a scenario | pick from `scenarios/*.list` → `start-real-lan.sh --scenario NAME` |
| 4 Stop selected devices | checklist (Space selects) → `stop-real-lan.sh NAME...` (keeps IPs) |
| 5 Stop all devices | confirm, then "hand IPs back?" → `stop-real-lan.sh [--release]` |
| 6 Self-test | `selftest-real-lan.sh` |
| 7 Export inventory | `export-inventory.sh -o ../results` |
| 8 Logs and history | last start log, watchdog log, or the last 30 start/stop runs |

The menu runs the same scripts as the table below, without their prompts (it asks its own
questions instead). Needs `whiptail` (preinstalled on Ubuntu; else `sudo apt install -y whiptail`).

### Commands

| Task | Command |
|---|---|
| Start devices, **asks how many** | `sudo bash start-real-lan.sh` |
| Start N more without the prompt | `sudo bash start-real-lan.sh --count 20` |
| Start **all** not-running devices | `sudo bash start-real-lan.sh --all` |
| Pick devices in random order | add `--random` (default is `lab.conf` order: base devices first) |
| Turn on **CVE banners** (cameras/routers) | add `--cve` (the interactive run also asks). See *CVE devices* below |
| Start **specific** devices | `sudo bash start-real-lan.sh --only "iphone17pro dysonpurifier teslamodely2025"` |
| Start on a specific NIC | add `-i enp0s3` |
| Start without fingerprint probes | add `--no-probes` (see 5.8) |
| List devices with MAC + IP | `sudo bash status-real-lan.sh` |
| Start a **scenario** (preset set) | `sudo bash start-real-lan.sh --scenario smart-home-20` (list: `--list-scenarios`) |
| **Stop everything** (devices keep their IPs) | `sudo bash stop-real-lan.sh` |
| Stop some devices | `sudo bash stop-real-lan.sh iphone dcs930l` |
| Stop and hand IPs back to the router | add `--release` |
| **Self-test** every running device | `sudo bash selftest-real-lan.sh` |
| Restore devices after a reboot (manual) | `sudo bash start-real-lan.sh --restore` |
| Device logs | `sudo docker exec <name> cat /var/log/startup.log /var/log/announce.log` |
| Shell inside a device | `sudo docker exec -it <name> bash` |
| Keep weak creds (`admin/admin`, telnet) | add `--allow-weak-creds`. **Only on a network you control** |

Notes:
- Starting all 150 takes about 3 minutes: devices start 1 s apart (`--delay`) so the router isn't
  flooded, then the script waits for DHCP leases.
- **Runs add up.** Each run finds the devices already running, leaves them alone, and starts only
  the number you ask for from the rest. Example: run 1 starts 20; run 2 says "running now: 20"
  and asks how many of the remaining 130 to add.
- The prompt also shows free memory and roughly how many more devices fit. If you ask for more,
  it warns you and asks for confirmation.
- **Stopping keeps IPs.** `stop-real-lan.sh` no longer hands leases back, so devices get the same IP
  when started again. Use `--release` if you want to free the addresses.
- **After a VM reboot**, the boot service (5.3) restores the devices automatically. Without it,
  run `start-real-lan.sh`: it asks "N device(s) were running before ... Restore them? [Y/n]".

### 5.1 Scenarios

Preset device sets in `scenarios/*.list`. Each file is a description line, an optional
`# options: --cve` line, and one device name per line, so you can add your own.

| Scenario | Devices | What |
|---|---|---|
| `smart-home-20` | 20 | phones, laptop, TVs, speakers, a few IoT devices, a car |
| `apartment-50` | 50 | smart home + consoles, wearables, lots of IoT |
| `vulnerable-office` | 31 | all CVE devices (CVE profile on) + office kit |
| `apple-home` | 17 | all-Apple household |
| `appliances-and-cars` | 19 | home appliances, cars, Wi-Fi SD cards |
| `base-50` | 50 | the 50 base devices |

At the interactive prompt you can also type a scenario name instead of a number. Scenarios add
to what's running: devices already running are skipped.

### 5.2 Self-test

`sudo bash selftest-real-lan.sh` starts a short-lived probe device on the LAN (the VM itself can't
reach its macvlan devices). From there it checks every running device: IP, ping, mDNS name, and
the expected open ports, including the CVE banner port. Exit code 0 means everything passed.

```
DEVICE                 IP              PING MDNS  PORTS              RESULT
dcs930l                192.168.0.40    ok   ok    2/2 open           PASS
wvc80n                 192.168.0.145   ok   ok    1/1 open           PASS [CVE-2021-35395]
...
51/51 devices passed
```

### 5.3 Restore after reboot (boot service)

```bash
sudo bash install-service.sh            # once; installs + enables hnslab-restore.service
sudo bash install-service.sh --remove   # uninstall
```

At boot, the service waits for Docker and the shared folder, then brings back exactly the devices
that were running when the VM went down (same CVE setting, same IPs). Devices you stopped
with `stop-real-lan.sh` aren't brought back. Log: `sudo journalctl -u hnslab-restore -b`.

### 5.4 Slim device image

```bash
sudo bash build-image.sh     # once, ~1 minute; builds hnslab/device:slim (201 MB)
```

Once built, it's used automatically for new devices instead of `kathara/base` (819 MB). It saves
disk and download time; memory per device is the same (~17.5 MiB, mostly the device's own
services). Force an image with `IMAGE=kathara/base:latest sudo -E bash start-real-lan.sh`.

### 5.5 More devices than one VM: shards

One VM holds roughly 200 devices, limited by memory, and the router pool has ~250 addresses.
To split the lab across VMs, give each VM the same shared folder and a shard number:

```bash
# VM 1                                    # VM 2
sudo bash start-real-lan.sh --shard 1/2   sudo bash start-real-lan.sh --shard 2/2
```

Each VM then handles a fixed, non-overlapping half of the device list (75 + 75 for 150 devices),
and all other options work as usual. For the boot service on a shard VM, edit `ExecStart` in
`/etc/systemd/system/hnslab-restore.service` to add `--shard I/N`.

### 5.6 Settings, logs, history, DHCP-pool check

- **`hnslab.conf`** holds the defaults: NIC, delay, image, CVE (`""` ask / `1` on / `0` off) and the
  router's DHCP pool. Command-line flags override it.
- **Logs:** every start writes `/var/log/hnslab/start-<date>.log` (the last 50 are kept).
- **History:** `/var/lib/hnslab/history.jsonl` has one JSON line per start or stop: time, mode
  (count / scenario / restore / only), CVE on/off, devices started or stopped, and how many were
  running afterwards.
- **DHCP-pool check:** before starting, the script counts lab devices plus other hosts that answer
  ping in `POOL_START`–`POOL_END`. If fewer than `POOL_RESERVE` addresses would be left for your
  real devices, it warns and asks. Hosts that don't answer ping (sleeping phones) aren't counted,
  so keep a margin. Skip the check with `--no-pool-check`.

### 5.7 Watchdog (self-repair)

```bash
sudo bash install-service.sh --watchdog   # every 10 minutes: self-test, restart failing devices
sudo bash watchdog.sh --dry-run           # one round by hand, only report
```

A failing device is restarted with the same MAC, IP and CVE setting. If more than 10 devices fail
at once, it restarts nothing and only logs: that points to a network problem, not to the devices.
Log: `/var/log/hnslab/watchdog.log`.

### 5.8 Fingerprint probes (`probes.py`)

Scanners don't only look at MAC, DHCP and mDNS; they also send protocol probes. Devices whose real
counterpart answers such probes on a home LAN have `# probe:` lines in their `.startup` file, and
`probes.py` answers them the way the real device does (identity strings only, nothing exploitable):

| Kind | Port | What the scanner gets |
|---|---|---|
| `snmp` | udp/161 | SNMP v1/v2c system group (`sysDescr`, `sysObjectID`, `sysName`, uptime), `ifPhysAddress`, extra OIDs; silent on a wrong community |
| `pjl` | tcp/9100 | `@PJL INFO ID/STATUS/CONFIG` (printer model) |
| `ipp` | tcp/631 | IPP Get-Printer-Attributes: make and model, IEEE-1284 device ID, firmware, UUID |
| `rtsp` | tcp/554 | RTSP `OPTIONS` with `Server:`; `DESCRIBE` → 401 with the camera's auth realm |
| `mqtt` | tcp/1883, 8883 | MQTT CONNACK "not authorized" (`tls=1` for 8883) |
| `tls` | tcp/443 etc. | TLS with the device's own certificate (CN/O like the real one), then an HTTP reply |
| `http` | tcp/80 etc. | chosen `Server:` header, title, status, redirect, auth realm |
| `wsd` | udp/3702 | WS-Discovery Hello + ProbeMatches (ONVIF cameras, WSD printers) |
| `onvif` | tcp | ONVIF `GetSystemDateAndTime`, `GetDeviceInformation` (or "not authorized") |
| `netbios` | udp/137 (+5355) | NetBIOS name and node-status answers (incl. MAC); `llmnr=1` adds LLMNR |

Example (`hpofficejet9135.startup`):

```
# probe: snmp community=public;sysDescr=HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM 2412A;sysObjectID=1.3.6.1.4.1.11.2.3.9.1;sysName=HP-OfficeJet-Pro-9135e;1.3.6.1.2.1.25.3.2.1.3.1=HP OfficeJet Pro 9130b series
# probe: pjl id=HP OfficeJet Pro 9130b series;firmware=2412A
# probe: wsd types=wsdp:Device wprt:PrintDeviceType wscn:ScanDeviceType;xaddrs=http://{ip}:3911/
```

Keys are `key=value` separated by `;` (write `\;` for a literal `;`); values may use `{ip}` and `{mac}`.
The key list per kind is at the top of `probes.py`. `tests/test_lab.py` checks every probe line
parses and that no probe takes a port a real listener of that device already uses.

- A probe on a port that was only an accept-and-close stub (`tcpstub.py`) replaces that stub.
- TLS certificates are made once per device on the VM (`/var/lib/hnslab/certs/`) and reused,
  so a device shows the same certificate after every restart, like real firmware.
- Per device log: `sudo docker exec <name> cat /var/log/probes.log`. The self-test also checks
  the probes' TCP ports.
- `--no-probes` starts devices without probes, e.g. to measure a scanner with and without them
  (`compare_scan.py`, 6.1).
- Some devices have a probe on purpose and others don't: phones, wearables and cloud-only
  devices answer none of these probes in reality.

### CVE devices (for vulnerability-scanner testing)

All CVE devices are **banner-only**: they advertise a known-vulnerable software version string so
scanners and `../gen_dashboard.py` flag them. Nothing behind the banner can be exploited.

- **13 dedicated CVE mocks** are always part of the lab (e.g. `hikvisioncve`, `realteksdk`,
  `pi5server`). See the CVE groups in [DEVICES.md](DEVICES.md).
- **CVE profile (`--cve`):** 13 normal cameras/routers listed in `cve-profile.conf` *also* show a
  vulnerable banner on one extra port, for example `wvc80n` → HTTP/80 `Boa/0.94.14rc21`
  (CVE-2021-35395). Without `--cve` they behave as normal devices.
- When the CVE profile is on, the CVE devices start **first**. Answering **26** to the prompt
  therefore starts exactly the 26 CVE devices.
- `status-real-lan.sh` shows a **CVE** column and "N showing a CVE banner".
- To change which devices are in the profile, edit `cve-profile.conf` (one line per device:
  `device proto port CVE banner`; proto is `http`, `ssh` or `upnp`). Use a banner that matches a rule in
  `../gen_dashboard.py`, and a port the device doesn't already use. A `upnp` entry also needs
  `cve-upnp/<device>/<name>.xml`: it is served as the UPnP description with the banner as SERVER
  header, and SSDP points at it (`decox55`: miniupnpd 1.0).
- **UPnP and Bonjour are realistic on purpose.** 9 CVE mocks send SSDP + a UPnP description with
  the model only (as real devices do); a version appears only in SERVER headers (D-Link
  `DIR-645 Ver 1.03`, miniupnpd, Twonky) and some Bonjour TXT (D-Link `_dcp fw_ver`, QNAP
  `_qdiscover fwVer`). Hikvision, NETGEAR, QNAP, Zyxel and Realtek show no version there, so a
  scanner must combine discovery (model) with the HTTP/SSH/FTP banners (version). See the
  root README, "UPnP and Bonjour".

```
$ sudo bash start-real-lan.sh
    CVE devices       : 13 dedicated CVE mocks always available;
                        13 cameras/routers can also show a CVE banner (cve-profile.conf)
Turn on the CVE profile for this run? (banner-only, CVE devices start first) [y/N]: y
    CVE profile ON: 26 CVE device(s) not running yet are queued first
How many more devices do you want to start? [1-150, 'all', 0 = none] (Enter = all): 26
  hikvisionds2cd202pfi: ... [CVE-2017-7921]
  wvc80n: ... [CVE-2021-35395]
  ...
26 of 150 devices running (26 showing a CVE banner)
```

### What a start looks like

```
$ sudo bash start-real-lan.sh
==> parent NIC: enp0s3   image: kathara/base:latest

==> HNS Device Lab
    devices available : 150
    running now       : 20
    not running       : 130
    memory free       : 3762 MB (room for ~230 more devices)

How many more devices do you want to start? [1-130, 'all', 0 = none] (Enter = all): 30
==> starting 30 of 130 not-running devices (lab.conf order); 20 already running
==> starting devices
  iphone15pro: mac=3c:22:fb:e2:c1:0c host=iPhone-15-Pro model=iPhone16,1
  ...
==> 30 device(s) started this run; 50 of 150 now running. Waiting for DHCP leases from your router
DEVICE                   MAC                 IP
antscam                  b0:d5:9d:9f:9f:4f   192.168.0.171
...
50 of 150 devices running
```

---

## Part 6: See the devices

Scan from **another device** on the network. The VM itself can't reach its own macvlan devices;
that's normal Linux behaviour.

| Tool | What you see |
|---|---|
| **Fing** (phone) | ~150 new devices: vendor (from MAC), hostname, Apple models (e.g. *iPhone 15 Pro*), UPnP/mDNS names |
| Router admin → client list | DHCP hostnames (`iPhone-17-Pro`, `Tesla_Model_Y`, `Samsung-Family-Hub`, …) |
| Windows `arp -a` | one IP + MAC per device |
| `nmap -sn 192.168.0.0/24` | host discovery |
| `nmap -sV -p 21,22,80,5000,8080 <ip>` | service banners, incl. CVE mocks |
| `../gen_dashboard.py` | CVE-flagged dashboard (Kathará mode, `../start-lab.sh`) |

Windows' own `.local` lookups (`Resolve-DnsName x.local`) fail while the Ethernet profile is
*Public*. Set it to Private, or use a phone.

---

### 6.1 Measure a scanner against the ground truth

```bash
sudo bash export-inventory.sh -o ~/hnslab/results    # what is really running (JSON + CSV)
# scan from another device; export as nmap XML (nmap -oX scan.xml ...) or a CSV (e.g. Fing)
python3 compare_scan.py ~/hnslab/results/inventory-<time>.json scan.xml --report report.md
```

Example output (illustrative numbers):
```
Lab devices found        : 48/51 (94%)
  with a matching name   : 39/51 (76%)
CVE devices flagged      : 20/26 (77%)
Other (non-lab) hosts    : 7
Not found: ringpro2, wyzecamv4, applewatchs10
```

The Markdown report lists every device: found or not, the scanner's name for it, and the CVE
result. "Other hosts" are your real devices, not errors. Export the inventory right before the
scan, because IPs can change between runs.

## Part 7: Add a new device

1. Copy a similar file, e.g. `../iphone15pro.startup` → `../mynewdevice.startup` (lowercase, no spaces).
2. Edit:
   - `ip link set eth0 address …`: unique MAC. Keep the vendor's real OUI (first 3 bytes), or use
     `02:xx:…` if unknown. The first byte must be even (not multicast).
   - `dhcp-client-identifier 1:<mac>`, `host-name "…"`, `vendor-class-identifier` and the `request` list.
   - Services at the bottom (helpers: `bsrv.py` HTTP with a custom `Server:` header, `tcpstub.py`
     open ports, `banner.py` SSH/FTP banners).
3. Optional discovery lines near the top, as comments:
   ```
   # mdns-model: iPhone18,1 "iPhone"
   # mdns-service: _raop._tcp 7000 "{MAC}@Apple TV" am=AppleTV14,1;vs=870.14.1
   # (optional "instance name"; {mac} {macl} {MAC} {mac6} = this device's MAC in 4 formats)
   # upnp: 5000 rootDesc.xml /var/www/upnp/rootDesc.xml Linux/2.6 UPnP/1.0 miniupnpd/1.0
   ```
4. Add `mynewdevice[0]=A` to `../lab.conf` (needed for Kathará mode and the device list grouping).
5. Start it: `sudo bash start-real-lan.sh --only mynewdevice`
6. Update the inventory: `python3 gen_device_list.py` (rewrites `DEVICES.md`).

---

## Part 8: Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Bridged Adapter *Name* list empty | Bridge driver missing → step 2.1 |
| VM internet very slow (KB/s), LAN fast; `ethtool -S enp0s3 \| grep long_length` counts rise | RSC on the Windows NIC → step 2.2 |
| VM gets a `10.0.2.x` IP | Adapter still on NAT → step 4.2 |
| Devices show `<no lease>` | DHCP pool full → Part 3. Also check the router's client limit / MAC filtering |
| Devices not visible from the phone | Laptop on Wi-Fi instead of Ethernet; promiscuous mode not *Allow All*; scanning from the VM itself |
| `/mnt/hnslab` empty | `sudo mount -t vboxsf hnslab /mnt/hnslab`; check the Guest Additions (4.4) |
| `Permission denied` running `./script.sh` | Shared folders drop the exec bit; use `sudo bash script.sh` |
| apt "could not get lock" | Another apt is running (e.g. unattended upgrades); wait for it |
| VM won't start: "VT-x is not available" | Hyper-V is blocking VirtualBox: `bcdedit /set hypervisorlaunchtype off` + reboot (disables Docker Desktop/WSL2) |
| A device's mDNS/SSDP doesn't work | `sudo docker exec <name> cat /var/log/announce.log` |
| With ~150 devices the VM's own IP stops answering (SSH drops), devices may keep working | Out of memory: on 6 GB, ~150 devices left <1 GB available and systemd services (resolved, journald, logind, oomd) crashed (`ls /var/crash`). Give the VM **8 GB** (4.2), or start fewer. The VM has no swap, so memory pressure hits hard |

---

## Part 9: Security notes

- Every device is reachable by **everyone on your network**. Run the lab only on a network you control.
- `admin/admin` passwords and telnet are **removed by default**. Keep it that way unless you need them.
- The **CVE devices are banner-only mocks**: they print a vulnerable version string, but nothing
  behind it can be exploited. They're safe targets for vulnerability scanners.
- With IPv6 Pass-Through, devices also get public IPv6 addresses. Only the primary router's
  firewall protects them. Check that it blocks incoming IPv6.
- **SSH key-only:** `sudo bash harden-vm.sh` turns off SSH password and root login. It refuses
  unless your user already has a key installed, and the VirtualBox console still accepts your
  password. Undo with `--undo`.
- **Change the VM password** (`passwd`), especially if it's a simple one.
- **Isolate the lab (recommended for CVE devices):** if your router has a *guest network* or
  *VLAN* option, put the laptop's Ethernet port (or a dedicated switch port) on its own network
  without access to your main LAN. Then scanners on that network see the lab, and the lab can't
  reach your own computers. Without router support, keep the CVE profile off when you aren't testing.
- Don't commit secrets. `.gitignore` excludes `.claude/settings.json`, which contains a plaintext
  JFrog token. **Rotate that token in JFrog.**

---

## Files

| File | Purpose |
|---|---|
| `start-real-lan.sh` | Start devices (macvlan + DHCP + services + announcements) |
| `stop-real-lan.sh` | Stop all or named devices (keeps IPs; `--release` frees them) |
| `selftest-real-lan.sh`, `selftest.py` | Check every running device from a probe on the LAN |
| `install-service.sh` | Boot-time restore service |
| `build-image.sh`, `image/Dockerfile` | Slim device image `hnslab/device:slim` |
| `harden-vm.sh` | SSH key-only on the VM |
| `setup-vm.sh` | One-command VM setup (safe to re-run) |
| `hnslab.conf` | Defaults: NIC, delay, image, CVE, DHCP pool |
| `watchdog.sh` | Self-test + restart failing devices (timer via `install-service.sh --watchdog`) |
| `export-inventory.sh` | Ground truth of running devices (JSON/CSV) |
| `compare_scan.py` | Score a scanner export (nmap XML / CSV) against the ground truth |
| `probes.py` | Fingerprint probes per device (`# probe:` lines): SNMP, PJL, IPP, RTSP, MQTT, TLS, HTTP, WS-Discovery, ONVIF, NetBIOS/LLMNR |
| `hnslab-menu.sh` | Terminal menu (whiptail) for start/stop/status/self-test/export/logs |
| `tests/run-tests.sh`, `tests/test_lab.py`, `tests/test_probes.py`, `tests/test_menu.sh` | Offline checks: syntax, shellcheck, unit tests, probes, menu (stubbed) |
| `QUICKSTART.md` | One-page quick start |
| `scenarios/*.list` | Preset device sets for `--scenario` |
| `status-real-lan.sh` | Device / MAC / IP table |
| `announce.py` | Per-device mDNS responder (RFC 6762: probe, rename on conflict, announce, NSEC, known-answer suppression; listens on advertised ports) + SSDP responder |
| `cve-profile.conf` | Which cameras/routers show a CVE banner with `--cve` |
| `cvebanner.py` | Banner-only HTTP/SSH version marker or UPnP description used by the CVE profile |
| `cve-upnp/` | UPnP descriptions for `upnp` entries in `cve-profile.conf` |
| `gen_device_list.py` | Regenerates `DEVICES.md` |
| `DEVICES.md` | Full device inventory (150) |
| `README.md` | Short overview of real-LAN mode |
| `../*.startup` | One file per device: MAC, DHCP fingerprint, services |
| `../lab.conf` | Kathará lab definition (device groups) |
