# HNS Device Lab

A simulated home network of 150 devices: phones, IoT, home appliances, cars, Wi-Fi SD cards and
CVE banner mocks. You can run it as a Kathará lab, or put every device on your real network.

**Origin:** this project started from the **SIT IoT Lab** reference. Its 50 devices make up the
lab's **base devices**, spread over three network groups; everything else was added on top.

> The lab has grown to **150 devices**. To make them appear as real devices on your home network
> (VirtualBox VM + macvlan), see **[real-lan/GUIDE.md](real-lan/GUIDE.md)**. Full inventory:
> **[real-lan/DEVICES.md](real-lan/DEVICES.md)**.

## Prerequisites

- **Docker Desktop** running (required by Kathará)
- **Kathará** installed:
  ```bash
  pip install kathara
  ```

## How to Run

```bash
cd /path/to/lab

# Start all devices
kathara lstart --noterminals   # sudo on Linux/macOS; on Windows set PYTHONUTF8=1 first

# Attach to any device (opens a shell inside the container)
kathara connect dcs930l
kathara connect hikvisionds2cd202pfi
kathara connect arloq

# Stop and clean up
sudo kathara lclean
```

## Network Topology

The base devices are split over three Kathará bridges (network groups):

| Bridge | Group | Devices |
|--------|-------|---------|
| A | group 1 | testuser-PC, iPhone, DCS-930L, XBox360, HP374CA5, MacBook-Pro, SonosZP, HTIV-300, XBOXONE, tv327a930ea014, Philips-hue, Belkin, ROKU4, FireTVStick-Gen2, kindle-pw, HIKVISIONDS-2CD202PF-I, KARBONN-K9-VIRAAT-4G, PixelXL, Chromecast2, Google-Home, arlo-q, hs100, DCS-P6000LH, AppleWatch |
| B | group 2 | Room2Bravia, FireTV4K, SonosZB, GoogleHomeMini, echodot, DCS-8010LH-31BF, WemoNetCam, DCS-942LB, Galaxy-A40, DCS-700L, playstation4, cp-e22 |
| C | group 3 | honor8, ringbell, raspberryPi, WVC80N, echoShow, ipod, MiTV4I, echodot2, Philips-InSight-Baby, iBaby, antscam, OnePlus-6, canon, bp |

Group 2 and group 3 devices also connect to bridge A, so all groups can reach each other.

## DHCP router

`router` connects to all three bridges and runs `dnsmasq` as DHCP server and gateway, with IP forwarding between subnets:

| Bridge | Router IP | DHCP pool |
|---|---|---|
| A (eth0) | 192.168.1.1 | 192.168.1.100–250 |
| B (eth1) | 192.168.2.1 | 192.168.2.100–250 |
| C (eth2) | 192.168.3.1 | 192.168.3.100–250 |

`log-dhcp` is on, so every device's DHCP fingerprint (option 55 request list, vendor class, hostname, client ID) is written to `/var/log/dnsmasq.log` on the router. Leases are in `/var/lib/misc/dnsmasq.leases`.

```bash
kathara exec router -- cat /var/lib/misc/dnsmasq.leases
kathara exec router -- grep -E "vendor class|requested options|client provides name" /var/log/dnsmasq.log
```

## Added: extra devices

Five devices on bridge A that cover device types the base devices lack. **Their DHCP fingerprints are approximations from each device's known network stack, not captures from real hardware.** Replace them with real captures if you need exact fidelity.

| Kathará Name | Device | MAC (real vendor OUI) | Stack modeled | Services |
|---|---|---|---|---|
| shellyplus1 | Shelly Plus 1 relay | 24:0A:C4:3B:7E:10 (Espressif) | ESP32 lwIP | HTTP:80 `/shelly` discovery JSON |
| sonoffbasic | Sonoff Basic switch | 5C:CF:7F:A2:19:4C (Espressif) | ESP8266 lwIP, `ESP_xxxxxx` hostname | DHCP only |
| wyzecamv2 | Wyze Cam v2 | 2C:AA:8E:51:0D:92 (Wyze) | busybox udhcpc | DHCP only |
| synologyds218 | Synology DS218 NAS | 00:11:32:8F:4A:21 (Synology) | Linux DSM | UPnP:5000 `/description.xml`, SSH, admin/admin |
| lifxbulb | LIFX A19 bulb | D0:73:D5:26:B1:07 (LIFX) | embedded | DHCP only |

## Added 2026-11-17: iPhone line-up, current-market devices, CVE mocks

45 more devices, 117 in total. MACs use each vendor's real OUI. The DHCP request list (option 55)
is the real one for **iOS/iPadOS/tvOS/watchOS 17+** (`1,121,3,6,15,108,114,119,252`, checked with
tcpdump), **macOS 13+** and **Android 11+**. For other devices it is an approximation of the
device's network stack; each `.startup` header says which. Apple devices also publish their
model identifier over mDNS (`_device-info._tcp`), so scanners like Fing can show the exact model.

**iPhones (bridge A).** All have open tcp/62078 (lockdownd), an mDNS model and Bonjour `_companion-link` + `_rdlink` under the default name "iPhone" (the 2nd, 3rd... rename to "iPhone (2)", "iPhone (3)", as real iPhones do):

| Name | Model | ID | | Name | Model | ID |
|---|---|---|---|---|---|---|
| iphone15 | iPhone 15 | iPhone15,4 | | iphone16promax | iPhone 16 Pro Max | iPhone17,2 |
| iphone15plus | iPhone 15 Plus | iPhone15,5 | | iphone16e | iPhone 16e | iPhone17,5 |
| iphone15pro | iPhone 15 Pro | iPhone16,1 | | iphone17 | iPhone 17 | iPhone18,3 |
| iphone15promax | iPhone 15 Pro Max | iPhone16,2 | | iphone17pro | iPhone 17 Pro | iPhone18,1 |
| iphone16 | iPhone 16 | iPhone17,3 | | iphone17promax | iPhone 17 Pro Max | iPhone18,2 |
| iphone16plus | iPhone 16 Plus | iPhone17,4 | | iphoneair | iPhone Air | iPhone18,4 |
| iphone16pro | iPhone 16 Pro | iPhone17,1 | | | | |

Real iPhones use a random "Private Wi-Fi Address" by default. These use real Apple OUIs, as if
that setting were off, so scanners can identify the vendor.

**Current-market devices (bridge B):**

| Name | Device | Discovery / services |
|---|---|---|
| galaxys25ultra, galaxyzfold7, pixel10pro, oneplus13 | Galaxy S25 Ultra, Z Fold7, Pixel 10 Pro, OnePlus 13 | Android DHCP (`android-dhcp-15/16`) |
| ipadprom4 | iPad Pro 11" (M4) | mDNS model iPad16,3, `_companion-link`/`_rdlink` ("iPad"), tcp/62078 |
| macbookairm4 | MacBook Air 13" (M4) | macOS DHCP, model Mac16,12, mDNS `_companion-link`, `_airplay`/`_raop` (AirPlay Receiver) on tcp/5000+7000 |
| applewatchs10 | Apple Watch Series 10 | DHCP only |
| appletv4k3 | Apple TV 4K (3rd gen) | mDNS `_airplay`/`_raop`/`_companion-link`/`_mediaremotetv` ("Apple TV"), model AppleTV14,1, HTTP:7000 `AirTunes/870.14.1` |
| homepodmini | HomePod mini | mDNS `_airplay`/`_raop`/`_companion-link`, `_meshcop._udp` (Thread border router), model AudioAccessory5,1 |
| switch2, ps5pro, xboxseriesx | Switch 2, PS5 Pro (tcp/9295), Xbox Series X (`MSFT 5.0`) | DHCP |
| metaquest3 | Meta Quest 3 | Android DHCP |
| lgoledc4 | LG OLED C4 (webOS) | hostname `LGwebOSTV`, tcp/3000+3001, mDNS `_airplay`/`_raop` + `_hap` (HomeKit) |
| samsungframe | Samsung The Frame (Tizen) | HTTP:8001 `/api/v2/` device JSON, mDNS `_airplay`/`_raop` |
| sonosera100 | Sonos Era 100 | UPnP:1400 + SSDP, mDNS `_sonos`, `_spotify-connect`, `_airplay`/`_raop` |
| nesthub2 | Google Nest Hub (2nd gen) | mDNS `_googlecast._tcp`, HTTP:8008 `/setup/eureka_info`, tcp/8009 |
| echoshow8g3 | Echo Show 8 (3rd gen) | Fire OS (Android) DHCP |
| ringpro2, wyzecamv4, ecobeepremium, roborocks8 | Ring Pro 2, Wyze Cam v4, ecobee Premium, Roborock S8 | DHCP |
| decox55 | TP-Link Deco X55 | HTTP:80 (with `--cve`: miniupnpd 1.0 UPnP IGD on 5000 + SSDP) |
| hpofficejet9135 | HP OfficeJet Pro 9135e | mDNS `_ipp`/`_ipps`/`_pdl-datastream`/`_privet`/`_uscan`/`_uscans`/`_http` (HP layout from a real capture), HTTP:80 HP banner, tcp/631+9100 |

**CVE banner mocks (bridge C).** These are **banner-only**: each prints the vulnerable version
string so scanners and `gen_dashboard.py` flag it, but nothing behind the banner can be exploited.

| Name | Device | Banner | CVE |
|---|---|---|---|
| realteksdk | Realtek-SDK router | HTTP:80 `Boa/0.94.14rc21`; UPnP miniigd on 52869 `/picsdesc.xml` + SSDP | CVE-2021-35395 (+ CVE-2014-8361) |
| netgearr6250 | NETGEAR R6250 | SSH:22 `dropbear_2014.63`; UPnP IGD 5000 `/Public_UPNP_gatedesc.xml` + SSDP (model only) | CVE-2016-7406 |
| asusrtn12 | ASUS RT-N12 | SSDP + UPnP:5000 `rootDesc.xml`, SERVER `miniupnpd/1.0` | CVE-2013-0230 |
| qnapts251 | QNAP TS-251 NAS | HTTP:8080 `Apache/2.4.49 (Unix)`; UPnP 49152 + SSDP (model only); mDNS `_qdiscover` `fwVer=4.5.4`, `_smb`, `_http` | CVE-2021-41773 |
| wdmybooklive | WD My Book Live | FTP:21 `vsFTPd 2.3.4`; Twonky DLNA on 9000 + SSDP (`TwonkyMediaServer/5.1.9`); mDNS `_smb`/`_afpovertcp`/`_adisk`/`_http` | CVE-2011-2523 |
| zyxelnas326 | Zyxel NAS326 | FTP:21 `ProFTPD 1.3.5`; UPnP 49152 + SSDP (model only) | CVE-2015-3306 |
| mikrotikhap | MikroTik hAP ac2 | FTP:21 `MikroTik 6.40.7`, tcp/8291 Winbox | CVE-2018-14847 |
| pi5server | Raspberry Pi 5, Ubuntu 24.04 | SSH:22 `OpenSSH_9.6p1 Ubuntu-3ubuntu13` | CVE-2024-6387 (regreSSHion) |

`scan.py` now also probes ports 21, 631, 1400, 3000, 7000, 8001, 8009, 8291, 9100, 9295, 52869 and
62078, and `gen_dashboard.py` has a rule for each CVE above.

## Added 2026-11-17 (batch 2): recent IoT, cars, Wi-Fi SD cards, home appliances

33 more devices, 150 in total. Where I couldn't confirm a vendor's real OUI, the device uses a
**locally-administered (randomized-style) MAC** (`02:…`), and its `.startup` header says so.
Scanners show those as "unknown vendor", which is also what many real devices look like now that
MAC randomization is common.

**Recent IoT, late 2024–2025 (bridge A):**

| Name | Device | Discovery / services |
|---|---|---|
| huebridgepro | Philips Hue Bridge Pro (2025) | UPnP:80 `/description.xml` + SSDP, mDNS `_hue._tcp` + `_matter._tcp`, tcp/443 |
| googletvstreamer | Google TV Streamer (2024) | mDNS `_googlecast._tcp`, HTTP:8008 `/setup/eureka_info`, tcp/8009 |
| nestthermostat4 | Nest Learning Thermostat 4th gen (2024) | mDNS `_matter._tcp` |
| echospot2024, echodotmax | Echo Spot (2024), Echo Dot Max (2025) | DHCP |
| aqarahubm3 | Aqara Hub M3 (2024) | mDNS `_hap._tcp` (HomeKit) + `_matter._tcp`, tcp/8080 |
| switchbothub3 | SwitchBot Hub 3 (2025) | mDNS `_matter._tcp` |
| roborocksaros10r | Roborock Saros 10R (2025) | tcp/58867 local protocol |
| bambulabh2d | Bambu Lab H2D 3D printer (2025) | tcp/990 FTPS, 8883 MQTT, 322 RTSPS, 6000 |
| powerwall3 | Tesla Powerwall 3 (2024) | tcp/443 gateway |
| sonosarcultra | Sonos Arc Ultra (2024) | UPnP:1400 + SSDP, mDNS `_sonos`, `_spotify-connect`, `_airplay`/`_raop` |
| kindlecolorsoft | Kindle Colorsoft (2024) | DHCP |
| reolinkargus4pro | Reolink Argus 4 Pro (2024) | tcp/9000, 554 |
| ecoflowdeltapro3 | EcoFlow DELTA Pro 3 (2024) | DHCP (ESP32) |

**Cars on home Wi-Fi for OTA updates (bridge B).** DHCP only, like a parked car:
`teslamodely2025`, `teslamodel3` (Tesla OUI), `rivianr1s`, `polestar3` (Android Automotive DHCP),
`ioniq5`, `fordmache`.

**Wi-Fi SD cards (bridge B), in station mode:** `flashairw04` (FlashAir W-04, HTTP:80 web UI +
`/command.cgi`), `ezsharesd` (ez Share, HTTP:80), `eyefimobipro` (Eye-Fi Mobi Pro). FlashAir and
Eye-Fi are discontinued but still in use.

**IoT home appliances (bridge C):**

| Name | Appliance | Discovery / services |
|---|---|---|
| samsungfamilyhub | Samsung Bespoke AI Family Hub+ fridge (2024) | tcp/8001 Tizen |
| bespokeaicombo | Samsung Bespoke AI Laundry Combo (2024) | DHCP |
| lgwashtower | LG WashTower ThinQ (2024) | DHCP |
| boschdishwasher | Bosch 800 Series dishwasher (Home Connect) | mDNS `_homeconnect._tcp`, tcp/443 |
| mielewasher | Miele W1 washer (Miele@home) | mDNS `_mieleathome._tcp`, HTTP:80 |
| dysonpurifier | Dyson Purifier Big+Quiet (2024) | mDNS `_dyson_mqtt._tcp`, tcp/1883 MQTT |
| roombacombo10 | iRobot Roomba Combo 10 Max (2024) | tcp/8883 MQTT/TLS |
| anovaoven, philipsairfryer | Anova Precision Oven 2.0, Philips Airfryer XXL Connected | DHCP (ESP32) |
| daikinac | Daikin AC + BRP069 Wi-Fi adapter | HTTP:80 `/common/basic_info`, `/aircon/get_control_info` |

## Known limitations

- `kathara/base` has no `telnetd` or `avahi-daemon`, so the Telnet and mDNS lines in some startup files fail silently. Use a custom image to get them.

## Base devices

| Name | Hostname | MAC | Services / Notes |
|---|---|---|---|
| testuser-PC | testuser-PC | 3C:A9:F4:0E:A1:E4 | DHCP client (Windows-like fingerprint) |
| iPhone | iPhone | 50:82:D5:83:75:0F | DHCP client (iOS fingerprint) |
| DCS-930L | DCS-930L | F0:7D:68:0D:A3:7F | D-Link camera, UPnP:8647, SSH, Telnet, admin/admin |
| XBox360 | XBox360 | 30:59:B7:3C:2F:97 | Xbox 360, UPnP:8647, TTL=128 |
| HP374CA5 | HP374CA5 | AC:E2:D3:37:4C:A5 | HP printer, TTL=255 |
| MacBook-Pro | MacBook-Pro | A4:D1:8C:65:88:EF | macOS laptop fingerprint |
| SonosZP | SonosZP | 94:9F:3E:86:6C:CF | Sonos Play:1, UPnP:8647 |
| HTIV-300 | HTIV-300 | EC:0E:C4:0B:6A:AF | Sony HT-IV300 home theatre, UPnP:8647 |
| XBOXONE | XBOXONE | C0:33:5E:8C:5F:EF | Xbox One, UPnP:8647, TTL=128 |
| tv327a930ea014 | tv327a930ea014 | D8:D4:3C:D0:4F:AF | Sony Bravia TV fingerprint |
| Philips-hue | Philips-hue | 00:17:88:4D:13:0B | Philips Hue bridge, UPnP:8647 |
| Belkin | Belkin | EC:1A:59:7A:62:4D | Belkin WeMo switch, UPnP:49153 |
| ROKU4 | ROKU4 | 08:05:81:E6:D4:A1 | Roku 4, UPnP:8060 |
| FireTVStick-Gen2 | FireTVStick-Gen2 | 24:4C:E3:8C:FD:57 | Amazon Fire TV Stick Gen2, UPnP:8647 |
| kindle-pw | kindle_pw | 84:D6:D0:91:2A:EF | Amazon Kindle Paperwhite |
| HIKVISIONDS-2CD202PF-I | HIKVISIONDS-2CD202PF-I | 64:DB:8B:72:76:6A | Hikvision IP camera, UPnP:8647, Telnet, admin/admin |
| KARBONN-K9-VIRAAT-4G | KARBONN_K9_VIRAAT_4G | 00:08:22:74:98:87 | Android phone (Karbonn) |
| PixelXL | PixelXL | AC:37:43:51:5B:BF | Google Pixel XL (Android 10) |
| Chromecast2 | Chromecast2 | 48:D6:D5:19:C7:01 | Chromecast 2nd gen, UPnP:8008 |
| Google-Home | Google-Home | 48:D6:D5:97:56:02 | Google Home smart speaker |
| arlo-q | arlo-q | 08:02:8E:38:EF:40 | Arlo Q camera, SSH, Telnet, admin/admin |
| hs100 | hs100 | AC:84:C6:1A:3D:D7 | TP-Link HS100 smart plug |
| DCS-P6000LH | DCS-P6000LH | B0:C5:54:47:82:EC | D-Link camera |
| AppleWatch | AppleWatch | 40:98:AD:C1:F2:F3 | Apple Watch fingerprint |
| Room2Bravia | Room2Bravia | 10:4F:A8:7D:E8:01 | Sony Bravia TV (room2), UPnP:8647 |
| FireTV4K | FireTV4K | 08:A6:BC:C7:EC:F1 | Amazon Fire TV 4K, UPnP:8647 |
| SonosZB | SonosZB | 78:28:CA:73:35:C1 | Sonos BOOST, UPnP:8647 |
| GoogleHomeMini | GoogleHomeMini | 20:DF:B9:BD:45:01 | Google Home Mini |
| echodot | echodot | 00:FC:8B:CD:0C:01 | Amazon Echo Dot |
| DCS-8010LH-31BF | DCS-8010LH-31BF | B0:C5:54:48:31:BF | D-Link camera, mDNS/Avahi |
| WemoNetCam | WemoNetCam | EC:1A:59:E4:FA:2F | Belkin WeMo NetCam, UPnP:49153 |
| DCS-942LB | DCS-942LB | B0:C5:54:27:F1:EF | D-Link camera, UPnP:8647 |
| Galaxy-A40 | Galaxy-A40 | F0:8A:76:BC:44:0F | Samsung Galaxy A40 (Android 9) |
| DCS-700L | DCS-700L | B2:C5:54:11:34:0F | D-Link Wi-Fi baby camera, UPnP:8846 |
| playstation4 | playstation4 | E8:D8:19:12:36:BF | Sony PlayStation 4 |
| cp-e22 | cp-e22 | 14:07:08:5C:70:CF | IoT device (dgiot) |
| honor8 | honor8 | 44:6E:E5:E5:73:FE | Huawei Honor 8 (Android 6) |
| ringbell | ringbell | F4:84:4C:4A:B6:CF | Ring doorbell (mysimplelink) |
| raspberryPi | raspberryPi | B8:27:EB:45:16:BF | Raspberry Pi 3 (BCM2835) |
| WVC80N | WVC80N | 00:25:9C:7E:7C:5F | Linksys WVC80N camera, UPnP:6789 |
| echoShow | echoShow | 68:9A:87:4A:1D:2F | Amazon Echo Show, UPnP:8647 |
| ipod | ipod | A4:F1:E8:51:7F:FF | Apple iPod Touch |
| MiTV4I | MiTV4I | 80:5E:4F:BF:E6:EF | Xiaomi Mi TV 4I (Android 6) |
| echodot2 | echodot2 | 6C:56:97:3D:B3:0F | Amazon Echo Dot (2nd), TTL=46 |
| Philips-InSight-Baby | Philips_InSight-Baby | 48:02:2A:A2:8A:8F | Philips InSight baby monitor |
| iBaby | iBaby | E0:76:D0:E1:64:2F | iBaby baby monitor |
| antscam | antscam | B0:D5:9D:9F:9F:4F | ANTSCAM security camera |
| OnePlus-6 | OnePlus_6 | 64:A2:F9:7B:79:EF | OnePlus 6 (Android 9) |
| canon | canon | 00:00:85:93:D5:4F | Canon EOS 70D camera, UPnP:49152 |
| bp | bp | CC:D4:A1:16:11:1F | Unknown device (bp), DHCP only |

## Notes

- UPnP devices serve their XML device description with `python3 -m http.server` on the device's UPnP port. That's enough for DHCP fingerprinting and device-discovery experiments.
- Devices with `admin/admin` credentials: DCS-930L, HIKVISIONDS-2CD202PF-I, arlo-q.
- Base devices keep their reference MACs and DHCP fingerprints (vendor-class-identifier, host-name, dhcp-client-identifier, requested options).
