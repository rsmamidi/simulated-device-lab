# Changelog: HNS Device Lab

## Unreleased: fingerprint probes

- `probes.py`: devices answer the protocol probes scanners send, the way the real device does
  (identity strings only): SNMP v1/v2c, PJL, IPP, RTSP, MQTT, TLS (per-device certificate),
  HTTP, WS-Discovery, ONVIF, NetBIOS/LLMNR. Configured by `# probe:` lines in the `.startup` files.
- 29 devices got probes: printers, NAS, cameras, routers, Cast/Sonos/TV, Windows PC, MQTT devices.
  Phones, wearables and cloud-only devices deliberately get none (the real ones answer none).
- DHCP option 60 fixes: Windows PC `MSFT 5.0`, Echo Hub `android-dhcp-11`, GoAhead camera
  `udhcp 1.20.2`; Nest Hub (Fuchsia) no longer sends one.
- `start-real-lan.sh`: runs the probes, swaps accept-and-close stubs for them, makes one
  self-signed certificate per device (kept in `/var/lib/hnslab/certs/`), `--no-probes`.
  The self-test also checks probe ports.
- Tests: `tests/test_probes.py` (49 tests) and a lab check that probe lines parse and don't clash
  with real listeners.
- Fix: the boot-time restore no longer fails when the Ethernet link is down. With nothing to
  restore it exits cleanly; otherwise it waits up to 120 s for a default route, then keeps the
  devices and says how to restore them by hand.
- Fix: `setup-vm.sh` raises the inotify limits (`/etc/sysctl.d/90-hnslab.conf`:
  `max_user_instances` 1024, `max_user_watches` 524288). The default of 128 is below one per
  container, so with 150 devices containerd logged "too many open files" and lost OOM events.
  `start-real-lan.sh` warns if the limit is still low.
- UPnP on CVE devices: 8 CVE mocks now send SSDP (alive NOTIFY + M-SEARCH replies) and serve a
  UPnP description XML: `realteksdk` (miniigd on 52869, `/picsdesc.xml`), `dlinkdir645`,
  `netgearr6250`, `tplinkarcher` (IGD), `qnapts251`, `zyxelnas326`, `hikvisioncve`,
  `wdmybooklive` (Twonky DLNA MediaServer on 9000). Realistic, like the captured descriptions in
  the lab and the real TP-Link router on the LAN: `modelNumber` is the model/hardware number,
  never the firmware. A version appears only where real devices show it: the SERVER header
  (D-Link `DIR-645 Ver 1.03`, Twonky, libupnp, miniupnpd). Hikvision, NETGEAR, QNAP, Zyxel show
  no firmware over UPnP; their CVE comes from the HTTP/SSH/FTP banner. Ports, paths and the
  remaining values are best guesses (marked in each file header).
- CVE profile: new `upnp` entry type (`cve-upnp/<device>/<name>.xml` + SERVER header, SSDP points
  at it). `decox55` now uses it: miniupnpd 1.0 IGD on 5000 with SSDP, instead of an HTTP banner.
  Not added to profile cameras without a real UPnP description server (GoAhead clones, Wyze,
  Tapo, Reolink, UniFi) or whose captured XML already exists (Hikvision, D-Link, Linksys, WeMo).
- `announce.py`: SSDP also answers and announces every device/service type in the description
  (e.g. `ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1`), as real UPnP stacks do.
- `cvebanner.py upnp PORT SERVER FILE.xml`: serves a UPnP description (`##URLBASE##` = device IP).
- Tests: SSDP target parsing, UPnP XML of CVE mocks and `upnp` profile entries.
- mDNS/Bonjour behaves like a real responder (mDNSResponder/avahi, RFC 6762): on joining, a
  device probes its names 3x, renames on a conflict exactly like Apple devices ("iPhone (2)",
  "iPhone-2.local"), then announces at 0/1/3 s and afterwards only answers queries (the 120 s
  re-announce loop is gone). Adds reverse PTR, NSEC ("no AAAA"), known-answer suppression,
  20-120 ms delay for shared answers, additional records in legacy unicast replies, real
  instance names (`"name"` in `# mdns-service:` / `# mdns-model:`, `{mac}`-style placeholders),
  and accept-and-close listeners on advertised TCP ports nothing else serves.
- Bonjour services for ~40 devices. From the real capture `cic_result_46devices.txt` (same
  devices the lab was built from): Hikvision `_CGI`/`_http`/`_psia`, D-Link `_dcp` (with
  `fw_ver`), Sonos and PS4 `_spotify-connect`, Mi TV `_sensy-remote`, HP printer layout. Best
  guesses (marked in each file): iPhone/iPad/Vision Pro companion-link + rdlink (default name
  "iPhone"), Mac AirPlay Receiver, Apple TV/HomePod, Cast, Sonos/Samsung/LG AirPlay 2, HomeKit
  `_hap`, NAS (`_smb`, Synology `_http` with DSM version, QNAP `_qdiscover` with `fwVer`, WD
  Time Machine), Shelly. `rp*` formats checked against a real Mac on the LAN.
- Fix: the self-test (and so the watchdog) read the last 4 bytes of an mDNS reply as the IP;
  it now parses the A record (replies now carry NSEC after it, as real ones do).
- Removed: the abandoned Wi-Fi exposure of Kathará mode (`expose-wifi.sh`, `forwarder.py`,
  `gen_expose.py`; phones only ever saw one device) and its dashboard column, an old
  `lab-bridged.tgz` backup, generated scan/dashboard leftovers, empty `shared/` and `__pycache__/`,
  `archive/` (original IMUNES `.imn` files and the first 6-device Kathará lab; unused; restore
  with `git checkout e67c685 -- archive`) and the Windows `kathara-venv` (outside the repo;
  `start-lab.sh` says how to recreate it).

## v1.1 — 2026-11-18

- Terminal menu `hnslab-menu.sh` (whiptail): show devices, start N / scenario, stop selected / all,
  self-test, export inventory, logs and history. `--install-launcher` adds an app-menu entry.
- Offline menu test `tests/test_menu.sh` (25 checks, stubbed whiptail/docker), part of `run-tests.sh`.
- Diagnosed the "VM drops off the network with 150 devices" issue: out of memory on 6 GB
  (systemd services crashed). VM raised to 8 GB; documented in GUIDE.md troubleshooting.
- Fix: a reboot during a long restore no longer loses the devices not yet restored
  (leftovers are now removed one by one, just before each is recreated).

## v1.0 — 2026-11-17

First tagged release.

### Lab
- 150 simulated home-network devices: phones (incl. iPhone 15–17), tablets, laptops, TVs,
  speakers, consoles, cameras, routers, NAS, printers, home appliances, cars on home Wi-Fi,
  Wi-Fi SD cards, and 13 dedicated CVE banner mocks.
- Started from the SIT IoT Lab reference (its 50 devices are the "base devices").
  Personal names removed from all device names.

### Real-LAN mode (`hns-device-lab/real-lan/`)
- Each device appears on the real network: own MAC, DHCP lease from the home router, services,
  mDNS/SSDP announcements.
- Interactive start: shows total, running and free memory, and asks how many to add; runs add up.
- CVE profile (`--cve`): 13 cameras/routers can also show a known-vulnerable banner
  (banner-only, nothing exploitable).
- Scenarios (`--scenario`): 6 presets.
- Stop keeps IP addresses (`--release` to free them); stop individual devices.
- Restore after reboot (`--restore`, plus the `hnslab-restore` boot service).
- Watchdog timer: self-test every 10 minutes, restarts failing devices (max 10 per round).
- Self-test from a probe on the LAN (ping, mDNS, ports).
- Ground-truth export and scanner comparison (`export-inventory.sh`, `compare_scan.py`).
- DHCP-pool check before starting; settings in `hnslab.conf`; per-run logs and history.
- Shards (`--shard I/N`) to split the lab across VMs.
- Slim device image `hnslab/device:slim` (201 MB instead of 819 MB).
- One-command VM setup (`setup-vm.sh`) and SSH hardening (`harden-vm.sh`).
- Offline test suite (`tests/run-tests.sh`): syntax, shellcheck, 15 unit tests.

### Housekeeping
- Project renamed to HNS Device Lab; old IMUNES context removed from the docs.
- Original `.imn` files and the early 6-device lab moved to `archive/`.
