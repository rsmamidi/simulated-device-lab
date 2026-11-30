# HNS Device Lab: quick start

For the full setup, see [GUIDE.md](GUIDE.md). The device list is in [DEVICES.md](DEVICES.md).

## You need

- Windows 11 (or any VirtualBox host) with **16 GB RAM**, **wired Ethernet** to the router (not Wi-Fi)
- VirtualBox 7.x with the bridged-networking driver; VT-x/AMD-V on
- An Ubuntu VM: **8 GB RAM, 4–6 CPUs, ~25 GB disk** (150 devices; fewer devices need less)
- A router with DHCP pool **≥ 150 + your own devices**, multicast (mDNS/SSDP) not filtered
- The scanner to test on **another** device on the same LAN

Full list: root [README.md](../../README.md#3-prerequisites).

## First time (new VM)

1. **Windows, once:** VirtualBox bridge driver installed, `Disable-NetAdapterRsc -Name Ethernet`,
   VM adapter **Bridged** on the wired NIC with **Promiscuous: Allow All**, shared folder `hnslab`
   → the `lab` folder (GUIDE.md Parts 2-4.2).
2. **Router, once:** DHCP pool `192.168.0.2 – 192.168.0.253`.
3. **In the VM:**
   ```bash
   sudo bash /mnt/hnslab/real-lan/setup-vm.sh --watchdog
   ```
   It installs Docker, Guest Additions, the slim image and the services. If it asks you to
   insert the Guest Additions CD or reboot, do that and run it again.

## Every day (in the VM)

Easiest: the menu (arrow keys + Enter). `bash hnslab-menu.sh --install-launcher` once adds it to the app menu.

```bash
cd ~/hnslab/real-lan
sudo bash hnslab-menu.sh                            # menu: show / start / scenario / stop / self-test / export / logs
sudo bash start-real-lan.sh                         # asks: how many devices / which scenario / CVE?
sudo bash start-real-lan.sh --scenario smart-home-20
sudo bash status-real-lan.sh                        # device, MAC, IP, CVE
sudo bash selftest-real-lan.sh                      # are all devices healthy?
sudo bash stop-real-lan.sh                          # stop all (they keep their IPs)
```

## Test a scanner

```bash
sudo bash export-inventory.sh -o ~/hnslab/results         # ground truth: what is running
# run your scanner from another device and export its results (nmap -oX scan.xml, or Fing CSV)
python3 compare_scan.py ~/hnslab/results/inventory-*.json scan.xml --report ~/hnslab/results/report.md
```

## Good to know

- After a VM reboot, the devices come back by themselves (boot service).
- Scan from **another** device (phone, laptop). The VM can't see its own devices.
- Defaults (NIC, delay, CVE, DHCP pool) live in `hnslab.conf`.
- Logs: `/var/log/hnslab/` (one per start, plus `watchdog.log`). History: `/var/lib/hnslab/history.jsonl`.
- Offline checks: `bash tests/run-tests.sh`.
