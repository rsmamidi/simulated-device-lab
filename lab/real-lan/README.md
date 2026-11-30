# HNS Device Lab: real-LAN mode (each simulated device appears on your real network)

> **New here?** Read **[GUIDE.md](GUIDE.md)**: full setup on a new VM, how to start and stop the
> lab, and troubleshooting. Full device list: **[DEVICES.md](DEVICES.md)** (150 devices).

The normal lab (`../start-lab.sh`) keeps devices on private Kathará bridges. A network
scanner only sees your laptop. In real-LAN mode, each device is a container on your
**physical** network, bridged at Layer 2 with macvlan:

- its own MAC address (real vendor OUI from its `.startup`)
- its own IP, leased by **your home router's DHCP**, with the original DHCP
  fingerprint (host-name, vendor class, option 55)
- its original services (HTTP/UPnP, SSH, ...)
- mDNS/Bonjour (`<hostname>.local`, model, the services the real device advertises; joins like a
  real responder: probe, rename on conflict, announce) and SSDP/UPnP (`announce.py`)

Fing, `nmap -sn`, or your router's client list will show up to 150 new devices.

```
 phone (WiFi) ──┐
                ├── home router (DHCP) ──── Ethernet ── laptop NIC ── VirtualBox bridged
 PC (WiFi)   ───┘                                                     └ Ubuntu VM ─ eth0
                                                                         ├ macvlan → dcs930l   F0:7D:68:...
                                                                         ├ macvlan → iphone    50:82:D5:...
                                                                         └ ... (one per device)
```

## Requirements

1. **Wired Ethernet** between the laptop and the router. WiFi client mode drops frames from
   extra MACs, so this does not work over WiFi. Devices on the router's WiFi still see the
   wired devices, because the router bridges wired and wireless together.
2. **Linux** host, either native or a VM. Docker Desktop on Windows can't do this (WSL2 is NAT).
3. Root on the Linux host, plus Docker, `iproute2`, and `nsenter` (util-linux).
4. Your router's DHCP pool must have free addresses (72+).

## VirtualBox setup (Windows laptop)

BIOS: no change needed if Hyper-V/WSL2 already runs (VT-x is then on). VirtualBox 7 runs
on top of Hyper-V. A green-turtle icon in the VM status bar means it's using Hyper-V. That's
slower, but fine.

1. Create a VM with **Ubuntu Server 24.04**, 2+ CPUs, **6 GB RAM**, and a 25 GB disk.
2. VM **Settings → Network → Adapter 1**:
   - Attached to: **Bridged Adapter**
   - Name: **Realtek PCIe GbE Family Controller** (your Ethernet card, *not* WiFi)
   - Advanced → **Promiscuous Mode: Allow All** (required, otherwise frames to device MACs are dropped)
   - Cable Connected: checked
3. Boot the VM and confirm it got an IP **from your home router** (same subnet as your laptop):
   ```bash
   ip -4 addr        # e.g. enp0s3 192.168.0.x
   ```
4. Install Docker and copy the lab into the VM:
   ```bash
   curl -fsSL https://get.docker.com | sudo sh
   # copy the lab folder in (scp, VirtualBox shared folder, or git)
   ```
5. Enable promiscuous mode on the guest NIC too:
   ```bash
   sudo ip link set enp0s3 promisc on
   ```

If the VM refuses to start with "VT-x is not available", Hyper-V is blocking VirtualBox.
Run `bcdedit /set hypervisorlaunchtype off` in an admin cmd and reboot. **This disables
Docker Desktop/WSL2** until you set it back to `auto`.

## Run

```bash
cd lab/real-lan
chmod +x *.sh
sudo bash start-real-lan.sh                    # asks: N running, how many more to start?
sudo bash start-real-lan.sh --count 20         # start 20 more, no prompt
sudo bash start-real-lan.sh --all              # start all not-running devices
sudo bash start-real-lan.sh -i enp0s3          # explicit NIC
sudo bash start-real-lan.sh --only "dcs930l iphone philipshue"   # specific devices
sudo ./status-real-lan.sh                      # device / MAC / IP table
sudo ./stop-real-lan.sh                        # remove all (they keep their IPs; --release frees them)
sudo bash hnslab-menu.sh                       # or: terminal menu for all of the above
```

Then scan **from another device**, such as Fing on a phone, the router admin page, or
`nmap -sn 192.168.0.0/24` from Windows. The Linux host can't reach its own macvlan
children. That is a kernel macvlan property, not a bug.

## Troubleshooting

- **VM internet very slow (KB/s) while the LAN is fast**: if `ethtool -S enp0s3 | grep long_length`
  in the VM shows large counts, the Windows NIC is coalescing received packets into frames
  over 1500 bytes, and the VM's emulated e1000 drops them. Fix it on Windows (admin PowerShell):
  `Disable-NetAdapterRsc -Name Ethernet`. Undo with `Enable-NetAdapterRsc -Name Ethernet`.
- **Bridged Adapter "Name" list empty**: the VirtualBox bridge driver isn't installed. Run in an admin shell:
  `netcfg -v -l "C:\Program Files\Oracle\VirtualBox\drivers\network\netlwf\VBoxNetLwf.inf" -c s -i oracle_VBoxNetLwf`
- **`Resolve-DnsName x.local` fails on Windows** while other scanners see the device: Windows blocks
  mDNS when the network profile is *Public*. Set it to Private, or test from a phone.

## Adding a device

1. Copy a similar `../<device>.startup` (for example `iphone15pro.startup`) to `../<newname>.startup`.
2. Change the MAC (keep the vendor's real OUI), the `host-name`, and the services.
3. Optionally add discovery lines, as comments, near the top:
   ```
   # mdns-model: iPhone18,1 "iPhone"               -> _device-info._tcp model= (Fing shows the model)
   # mdns-service: _airplay._tcp 7000 "Name" k=v    -> DNS-SD service, repeatable; optional "instance
   #                                                   name"; {mac}/{MAC}/{macl}/{mac6} = own MAC
   # upnp: PORT PATH DESCFILE [SSDP SERVER STRING]  -> SSDP announce + M-SEARCH replies
   ```
   UPnP devices serving `/etc/linuxigd` with `python3 -m http.server PORT` are detected
   automatically.
4. Add `<newname>[0]=A` to `../lab.conf` (Kathará mode), then run
   `sudo bash start-real-lan.sh --only <newname>`.

## Notes

- By default, `admin/admin` passwords and `telnetd` are **stripped**, because devices are now
  reachable by everyone on your LAN. Use `--allow-weak-creds` only on a network you control.
- Devices start 1 s apart (`--delay`) so the router isn't flooded with DHCP requests.
- Logs inside each device: `docker exec <dev> cat /var/log/startup.log /var/log/announce.log`.
- Some routers cap the number of clients or use MAC filtering. Check the router if leases fail.
- Don't run the Kathará lab and the real-LAN mode on the same LAN segment at the same time.
  They use the same MACs.
