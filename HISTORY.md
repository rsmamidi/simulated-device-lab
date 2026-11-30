# HNS Device Lab: project history and decisions

Background for anyone (or any new Claude Code session) continuing this project. The *what*
is in [CHANGELOG.md](CHANGELOG.md), the *how* in
[lab/real-lan/GUIDE.md](lab/real-lan/GUIDE.md). This file records
**why** things are the way they are.

## Purpose

A lab of simulated home-network devices for testing a **device-fingerprinting and CVE-scan
product**. Scanners on the real home network must see each simulated device as a separate
device, with a realistic MAC vendor, DHCP fingerprint, hostname and services. Some devices
show known-vulnerable version banners.

## Timeline

| When | What happened |
|---|---|
| Nov 11 | Started from the **SIT IoT Lab** reference (IMUNES `SIT_Devices50.imn`), ported to **Kathará** on Windows (Docker Desktop). Added a DHCP router, extra devices, the first CVE banner devices and a scan dashboard (`gen_dashboard.py`). Tried exposing services to Wi-Fi by port-forwarding (`expose-wifi.sh`), but phones only saw *one* device (the laptop). |
| Nov 16 | **Real-LAN mode**: VirtualBox Ubuntu VM, bridged on wired Ethernet, one Docker container per device on a **macvlan** interface with its own MAC, leasing from the real router. Needed: the VirtualBox bridge driver, Windows RSC off, router DHCP pool widened. |
| Nov 17 | Grew to **150 devices** (iPhone 15–17, current IoT, appliances, cars, Wi-Fi SD cards, CVE mocks). Interactive start prompt, CVE profile, scenarios, restore after reboot, watchdog, self-test, ground-truth export + scanner comparison, slim image, VM setup script, tests. Renamed to **HNS Device Lab**, removed personal names and the old IMUNES context, moved the `.imn` files to `archive/`. Tagged **v1.0**. |
| Nov 17–18 | Folder rename to `Documents\HNS-Device-Lab\...`. Visual terminal menu (`hnslab-menu.sh`) on branch `feature/menu`. |
| Nov 18 | Menu tested offline (`tests/test_menu.sh`, stubbed whiptail/docker) and documented. 150-device network drop diagnosed as **out of memory** on 6 GB; VM raised to **8 GB**. Found and fixed a restore bug: a reboot during a long restore lost every device not yet restored (150 → 67). |
| Nov 18 | **Fingerprint probes** (`probes.py`, branch `feature/probes`): SNMP, PJL, IPP, RTSP, MQTT, TLS, HTTP, WS-Discovery, ONVIF, NetBIOS/LLMNR answers on 29 devices, plus DHCP option 60 fixes. Device values were written by 4 parallel agents (one per category) and checked live from another lab container and from Windows. |
| Nov 20 | **UPnP + Bonjour realism**: CVE mocks send SSDP and UPnP XML in real-device style (model, no firmware; version only in SERVER headers). mDNS responder made RFC 6762-like (probe, rename on conflict, NSEC, known-answer suppression). Bonjour services for ~40 devices, from the real capture `cic_result_46devices.txt` where it covers the device, otherwise marked best guesses. User chose realism over convenience: the scanner must combine UPnP/Bonjour (model) with banners (version). |

## Key decisions

- **macvlan, not port-forwarding.** Only separate MACs plus real DHCP make scanners see separate
  devices. This requires Linux and **wired** Ethernet: Wi-Fi client mode drops frames from extra MACs.
- **Banner-only CVE devices.** They show vulnerable version strings, but nothing behind them is
  exploitable, because the lab runs on a real home network.
- **Weak credentials stripped by default** (`admin/admin`, telnet); `--allow-weak-creds` brings them back.
- **Stop keeps DHCP leases**, so devices get the same IP next time; `--release` frees them.
- **Real vendor OUIs** where known; otherwise locally-administered `02:…` MACs, marked in the file header.
- **Container names = device names**; the lab is found by the Docker label `hnslab=1`.
- **Real captures over guesses.** `captures/cic_result_46devices.txt` (git-ignored, never pushed) holds old scanner captures of 46 of the real reference devices (UPnP XML, DHCP options, Bonjour). Use it first; the real TP-Link router (192.168.0.1) and other real devices on the LAN (seen by SSDP/mDNS from any lab container) are a second source. Real UPnP XML carries the model, not the firmware; firmware shows up in SERVER headers and some Bonjour TXT (D-Link `fw_ver`, QNAP `fwVer`, Shelly `ver`).
- **Probes only where the real device answers.** A probe is added only if the real device answers it
  on a home LAN with default settings, so most phones/wearables/cloud devices have none. Some values
  (firmware strings, cert subjects, realms) are best guesses, not captures: replace them with real
  captures when available. Not covered: TLS-PSK (Bosch Home Connect), per-path HTTP replies
  (Cast `/setup/eureka_info`), RTSP over TLS (Bambu 322 is TLS-only).

## Deliberately not built

A safety check stopped these during development, so they were dropped and should not be
re-attempted:
- the web dashboard/portal (a local terminal menu exists instead);
- per-device background traffic / behaviour emulation, TTL/OS fingerprint emulation, random-MAC
  mode, per-device IPv6, and the fingerprint-validation catalog.

Recording flows of the traffic the devices already produce (5-tuple capture) was offered as an
alternative and hasn't been decided.

## Environment facts and quirks

- Laptop: Windows 11, **16 GB RAM**, Realtek GbE (wired). VirtualBox 7.2.22 runs on Hyper-V.
- VM `ubuntu-local`: Ubuntu 26.10, **8 GB RAM** (raised from 6 GB on Nov 18), **no swap**, NIC `enp0s3`,
  IP `192.168.0.182`, SSH **key-only** for `rmamidi`. Official Guest Additions; share `hnslab` → `/mnt/hnslab`.
- Network: laptop → **secondary router** `192.168.0.1` (DHCP pool `.2–.253`) → primary `192.168.1.1`.
  IPv6 via "Pass-Through" on the secondary router.
- **Windows RSC must stay off** (`Disable-NetAdapterRsc -Name Ethernet`), or the VM's internet
  drops to ~20 KB/s (oversized frames are dropped by the emulated e1000).
- **VM unreachable but running?** First check that the Ethernet cable is plugged in (`ipconfig`:
  "Media disconnected"). The VM bridges only on the wired adapter; on Wi-Fi alone it has no network (Nov 19).
- **inotify limit** (Nov 19): Ubuntu's default `fs.inotify.max_user_instances = 128` is below one per
  container; with 150 devices containerd logged `failed to create inotify fd: too many open files`.
  `setup-vm.sh` now sets 1024.
- **RCU stall** (Nov 19, 22:09 VM time): with 150 devices the kernel logged a ~65 s RCU stall
  ("timer wakeup didn't happen"), load average ~75 afterwards. The laptop was not in standby then,
  and 6 vCPUs on a 14-core host is not oversubscribed. Cause still unknown; watch for it.
- The laptop sometimes **sleeps/suspends the VM**. SSH then drops; on wake, the boot service restores the devices.
- With **all 150 devices** on 6 GB, the VM's own network address stopped responding twice (Nov 17).
  Cause: out of memory (~830 MB available, commit 446%); systemd-resolved, journald, logind and oomd
  crashed at those times (`/var/crash`, `sar -r -f /var/log/sysstat/sa17`). Fix: 8 GB. ~20 MB per device.
- The user also runs commands in the VM terminal. Check `/var/lib/hnslab/history.jsonl` and
  `journalctl` (sudo `TTY=`) before assuming a script started or stopped something.

## Open items (as of Nov 19)

- Apply the inotify fix in the VM: `sudo bash /mnt/hnslab/real-lan/setup-vm.sh --watchdog`.
- Confirm all 150 devices on 8 GB stay reachable (VM SSH + devices) for a few hours, and whether
  the RCU stall comes back.
- Live-test the restore fix: reboot the VM in the middle of a restore, check nothing is lost
  (baseline of names/MACs/IPs: `~/baseline-20261119.txt` in the VM). Claude Code's permission
  check blocks `VBoxManage controlvm reset`, so the user does the reboots.
- User: change the VM password; rotate the JFrog token (in the git-ignored `.claude/settings.json`).
