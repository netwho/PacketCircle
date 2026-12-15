# PacketCircle

<p align="center">
  <img src="PacketCircle.png" alt="PacketCircle Logo" width="128">
</p>

[![Version](https://img.shields.io/badge/version-0.6.6-blue.svg)](CHANGELOG.md)
[![Status](https://img.shields.io/badge/status-public%20beta-orange.svg)](CHANGELOG.md)
[![License: GPL v2](https://img.shields.io/badge/License-GPL%20v2-blue.svg)](LICENSE)
[![Wireshark](https://img.shields.io/badge/Wireshark-4.0.x%20%7C%204.2.x%20%7C%204.4.x%20%7C%204.6.x%20%7C%205.0.x-1679A7.svg)](https://www.wireshark.org/)
[![C++/Qt6](https://img.shields.io/badge/C%2B%2B%2FQt6-Native-41CD52.svg)](https://www.qt.io/)
[![macOS](https://img.shields.io/badge/macOS-Universal%20Binary-000000.svg?logo=apple)](installer/macos-universal/)
[![Linux](https://img.shields.io/badge/Linux-x86__64-FCC624.svg?logo=linux&logoColor=black)](installer/linux-x86_64/)
[![Windows](https://img.shields.io/badge/Windows-x86__64-0078D6.svg?logo=windows&logoColor=white)](installer/windows-x86_64/)

**A native Wireshark plugin that turns packet captures into interactive circle and graph diagrams** — with protocol color coding (the legend lists the real protocols in the capture), deep protocol inspection, traffic volume indicators, and PDF report export.

> **Beta Status**: v0.6.6, fully functional, actively developed. Report issues via [GitHub Issues](https://github.com/netwho/PacketCircle/issues).

---

## Demo / Training Videos

▶️ **[Watch the intro video on YouTube](https://youtu.be/jg4O9rdUp_0)** — PacketCircle in action in under 4 minutes.

▶️ **[Watch the v0.5.x update video on YouTube](https://youtu.be/p4OCaTHJlEI?si=5DKXki0Ptnqg4QK-)** — Graph view, settings persistence, Star layout, and the macOS crash fix.

▶️ **[Watch the v0.4.x feature video on YouTube](https://www.youtube.com/watch?v=Q83vcK8hXJo)** — protocol info dialogs, Wi-Fi mode, bidirectional filtering, and more.

▶️ **[PacketCircle v0.4.7 Quickstart Training on YouTube](https://youtu.be/f1wBlKo-7nI)** — step-by-step walkthrough for new users.

📖 **[Training materials](training/TRAINING.md)** — written guides, use-case walkthroughs, and classroom exercises.

---

## What It Does

![PacketCircle Main View](screenshots/packetcircle-main.png)

*Hosts as nodes on a circle, connections as arcs — colored by protocol, weighted by traffic volume. The conversation list sits on the left.*

**See who is talking to whom, using which protocol, and how much** — instantly, from any PCAP or live capture.

| Capability | Description |
|---|---|
| **Circle visualization** | Hosts as nodes, connections as arcs — colored by protocol, sized by volume |
| **Graph view** | Interactive node-link topology diagram with 8 layouts, TCP Quality / Expert Info / Anomaly Score / High Risk edge coloring, node color modes, and score breakdowns — on by default (beta), the installer can leave it off |
| **Connection panel** | Click a line: per-port breakdown, TCP Quality grade and Expert Info counts in a panel docked beside the circle, with Filter, Follow TCP, TCP Details, TCP Stats (six charts: ACK round trip, segment size, gaps, data transferred, receive window, bytes in flight) and Compare |
| **TCP Quality & Expert Info** | 0–100 score per TCP connection from Wireshark's TCP analysis (resets, retransmissions, zero window, handshake time), plus Wireshark's Expert Info per connection |
| **Process on the capturing host** | The conversation panel shows `Process: curl (pid 3321)` when the capture carries process information (macOS: `sudo /usr/sbin/tcpdump -i pktap,en1 -P -w capture.pcapng`) |
| **Host names** | Names learned from the capture (DNS, LLMNR, mDNS, NetBIOS, DHCP, TLS server name, HTTP Host) in the circle, list, graph, panel and report; switch with the **Hosts: Name / Address** control |
| **Compare conversations** | Set a slow or failing conversation against a good one from the same capture — better / worse verdict per value |
| **20+ protocol info dialogs** | One click on the protocol button (or right-click a port): TLS certs with key exchange, RSA key size and **EC / P-256** flags per connection (see which cryptography each conversation uses), HTTP headers, FTP credentials, DNS answers, SSH key exchange, Kerberos tickets, and more |
| **Wi-Fi monitoring mode** | Visualize 802.11 captures with RSSI signal-quality color coding |
| **Smart search** | Search by IP, CIDR, port (`TCP 443`), protocol keyword (`TLS`, `SSH`, `SNMP`, …), or any Wireshark display filter |
| **Wireshark integration** | Apply display filters, follow TCP streams, open throughput/RTT graphs — all from within PacketCircle |
| **ntopng & Malcolm/Arkime** | One-click send to ntopng or upload PCAP to Malcolm/Arkime with automatic Arkime session filter |
| **PDF report** | Detailed report, A4 or US Legal, sections on or off: capture facts (with SHA-256), the circle, top hosts and IP pairs, ports, protocols, TCP analysis (RTT, retransmissions, quality grades, conversations to look at first), Expert findings and an optional EC / P-256 cryptography section, with contents and page numbers |
| **Cross-platform** | macOS Universal Binary (Intel + Apple Silicon), Linux x86_64, Windows x86_64 — Wireshark 4.x and 5.0 |

---

## Screenshots

### Circle View & Filtering

![Filter](screenshots/packetcircle-filter.png)

*Select a pair and apply a precise Wireshark display filter directly from the circle.*

### Protocol Information Dialogs

![HTTP Information](screenshots/packetcircle-http-info.png)

*The HTTP analysis for one connection: user agents, servers, status codes, content types and every request. Open it with the protocol button in the connection panel — HTTP, TLS/SSL, SMB, Kerberos, Email, SQL, VoIP and 13 more protocols have one.*

### Wi-Fi Monitoring Mode

![Wi-Fi Mode](screenshots/WiFi-Circle.png)

*802.11 captures: RSSI-based color coding (green = excellent, red = poor). Click any node for signal stats, frame breakdown, and management events.*

### Connection Panel

![Connection Panel](screenshots/packetcircle-connection-panel.png)

*Click a line to open the connection panel at the right edge of the circle: packets and bytes per direction, TCP Quality grade, Expert Info counts and the per-port breakdown. Below it: the protocol button (here **SMTP**), Filter, Follow TCP, TCP Details, TCP Stats and Compare; **Score** in the header explains the grade. Right-click a port row for every protocol dialog that applies.*

### Process on the capturing host (new in 0.6.4)

![Process in the connection panel](screenshots/packetcircle-process-info.png)

*When the capture carries process information, the connection panel names the process behind the conversation in a badge, next to the TLS version (here `wget`, pid 10221). On macOS capture with `sudo /usr/sbin/tcpdump -i pktap,en1 -P -w capture.pcapng`; Wireshark's own dumpcap and tshark drop it.*

### Cryptography per connection (new in 0.6.4)

![TLS Information with the Elliptic-Curve Cryptography block](screenshots/packetcircle-tls-crypto.png)

*The TLS Information dialog shows the key exchange and flags elliptic-curve use for each connection, with P-256 highlighted. In TLS 1.3 the certificate and signature are encrypted, so only the key-exchange group is visible.*

![Cryptography section of the PDF report](screenshots/packetcircle-ecc-report.png)

*The optional **Cryptography and cipher strength** section of the PDF report rates every TLS and SSH session **Excellent, Good, Weak or Suspicious**, gives the reason, and flags P-256 and short RSA keys (off by default; tick it in the PDF dialog). The TLS Information and SSH windows show the same rating.*

---

> **Beta — v0.6.6:** The Graph View, first introduced in v0.5.2, is installed by default. It is still in beta; behaviour and UI may change in future releases.

### Graph View — Star Layout with TCP Window Analysis

![Graph Star](screenshots/graph-star.png)

*Star layout with TCP Window edge coloring: the busiest host anchors the centre; edge color reveals receiver-side buffer pressure — green = healthy, orange = constrained, red = zero-window stall.*

### Graph View — Hierarchical Layout with Anomaly Score

![Graph Anomaly](screenshots/graph-anomaly.png)

*Hierarchical layout with Anomaly Score edge coloring: hosts are ranked top-to-bottom by traffic role; edge color surfaces port scans, flood patterns, and exfiltration — green = normal, red = high anomaly.*

### Graph View — Cluster Layout by Protocol / Service

![Graph Cluster](screenshots/graph-cluster.png)

*Cluster layout with Protocol/Service node coloring: hosts are grouped by the services they provide. Cross-cluster edges immediately reveal unexpected inter-service communication.*

---

## Graph View

The Graph view renders the same communication pairs as an interactive node-link topology diagram. Switch to it with the **Graph** button in the toolbar. The installer enables it by default; choose **Without Graph View** to leave it off (see below).

Each host becomes a hexagonal node sized by traffic volume. Connections are edges colored by the selected mode:

| Edge Color Mode | What it shows |
|---|---|
| **TCP Quality** | 0–100 score from Wireshark's TCP analysis · Green = excellent (80+) → Red = poor (<40) · Grey = not TCP |
| **Expert Info** | Worst Wireshark Expert Info severity · Red = error · Orange = warning · Yellow = note · Green = none |
| **Anomaly Score** | Green = normal · Red = port scan, flood, or exfiltration pattern |
| **Response Time** | Green < 5 ms · Yellow 5–50 ms · Orange 200–500 ms · Red > 500 ms |
| **Throughput** | Blue < 10 KB/s → Red > 10 MB/s |
| **TCP Window** | Green = healthy buffer · Red = zero-window stalls |
| **High Risk** | Grey = safe · Yellow = SSH/SNMP · Orange = RDP/WinRM · Red = Telnet/FTP/VNC · Violet = VPN/TOR |
| **Protocol** | Same application protocol palette as Circle view |

Node color modes include **Role** (Internal/External/Broadcast), **Service/Port**, **Protocol**, and **Function** (Remote Access / Shell / Messaging / File Transfer).

**8 layout algorithms:** Force-directed · Star · Circular · Grid · Cluster · Concentric · Hierarchical · Radial — each optimized for a different analysis task. See [graph-layout.md](graph-layout.md) for details.

**Clicking an edge** opens the connection panel, as in the Circle view. Its **Score** button lists every TCP Quality penalty, the TCP analysis counters, the Expert Info messages and the Anomaly Score signals. For TCP connections, TCP Window statistics (min/max/avg window size, zero-window events) are also shown. See [graph-scores.md](graph-scores.md).

### Graph View in Wi-Fi Monitoring Mode

In Wi-Fi monitor-mode captures (802.11 / radiotap), application-layer protocol data is not available — all traffic appears at the MAC layer. The Graph view adapts: edge colors reflect **RSSI signal quality** (green = excellent ≥ −55 dBm → red = poor < −75 dBm) and TCP Quality / Expert Info / Anomaly Score modes are not applicable.

The **Cluster layout** remains fully useful in Wi-Fi mode — it groups nodes by their 802.11 role rather than subnet:

| Cluster group | Members |
|---|---|
| **Access Points** | BSSID nodes (infrastructure mode APs) |
| **Data Stations** | Client devices exchanging data frames |
| **Management** | Nodes seen only in management frames (probes, beacons, auth) |
| **Broadcast / Multicast** | Broadcast and multicast MAC addresses |

This makes it easy to spot rogue APs, unassociated clients, and management-frame floods even without any IP or protocol context.

---

## Download & Install

### Option A — Download the zip for your platform

Each zip holds the installer and the plugin builds for that platform. No git or account needed.

| Platform | Download | Then |
|---|---|---|
| **macOS** (Apple Silicon + Intel) | **[⬇ PacketCircle-v0.6.6-macOS-universal.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-macOS-universal.zip)** | in Terminal, in the unzipped folder: `./install.sh` |
| **Linux** x86_64 | **[⬇ PacketCircle-v0.6.6-Linux-x86_64.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Linux-x86_64.zip)** | in the unzipped folder: `./install.sh` |
| **Windows** x64 | **[⬇ PacketCircle-v0.6.6-Windows-x86_64.zip](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Windows-x86_64.zip)** | double-click `install.bat` in the unzipped folder |

If `./install.sh` is refused, run `bash install.sh`. The installer detects your Wireshark version and installs the matching build.

### Option B — Clone the repository (all platforms)

```bash
git clone https://github.com/netwho/PacketCircle.git
cd PacketCircle
```

Then run the installer for your platform from the `installer/` directory:

| Platform | Steps |
|---|---|
| **macOS** | `cd installer/macos-universal` → `chmod +x install.sh` → `./install.sh` |
| **Linux** | `cd installer/linux-x86_64` → `chmod +x install.sh` → `./install.sh` |
| **Windows** | Open Command Prompt → `cd /d installer\windows-x86_64` → `install.bat` |

---

### Installer options — version and feature set

All installers offer two **versions** and two **feature sets**:

**Version:**
- `v.0.6.6` (latest, default — just press Enter) — cipher strength ratings for TLS and SSH, TLS version and process badges in the connection panel; 0.6.5 added RSA key size in TLS Information and the report; 0.6.4 added TCP Stats with six charts, host names from the capture, legend with the real protocols found, EC / P-256 detection in TLS Information and reports, process name of the capturing host; the PDF report (Detailed, A4 or US Legal, sections on or off), Wireshark 5.0 support, native-style Circle view with docked connection panel, TCP Quality score, Expert Info, Follow TCP / TCP Details / TCP Stats, compare conversations, protocol button for detected protocols
- `v.0.4.7` — stable legacy release (Wireshark 4.x only)

**Feature set** (v.0.6.6 only):
- `Full` (default — just press Enter) — Circle view, Table view, Wi-Fi mode, protocol analyses, PDF reports, ntopng/Malcolm integration, plus the **Graph View** beta (interactive topology diagrams, 8 layout modes, TCP Quality / Expert Info / Anomaly / High Risk edge colours)
- `Without Graph View` — everything above except the Graph View

> The default is v.0.6.6 Full. Just press Enter at each prompt to install it.

---

> All installers detect your Wireshark version, list the PacketCircle copies and other plugins of ours they find (and offer to remove them), install the matching build, and offer uninstall (optionally with saved settings). Just run and follow the prompts.

→ **Full installation guide, manual install, and uninstall:** [INSTALLATION.md](INSTALLATION.md)

---

## Supported Platforms

| Wireshark Version | macOS Universal | Windows x86_64 | Linux x86_64 |
|---|---|---|---|
| **5.0.x** ² | ✓ | ✓ | ✓ |
| **4.6.x** | ✓ | ✓ | ✓ |
| **4.4.x** | — | — | ✓ |
| **4.2.x** | — | — | ✓ |
| **4.0.x** | — | — | ✓ ¹ |

> ¹ Wireshark 4.0.x on Linux requires Qt6 (`libqt6widgets6`). The installer detects this and offers to install it.
> ² Wireshark 5.0 needs v.0.6.1 or later; it loads PacketCircle as a UI plugin (`plugins/5.0/ui/`).

---

## Documentation

| Document | Contents |
|---|---|
| **[INSTALLATION.md](INSTALLATION.md)** | Platform installers, manual install, prerequisites, uninstall |
| **[FEATURES.md](FEATURES.md)** | Every feature explained with use cases and controls reference |
| **[QUICKSTART.md](QUICKSTART.md)** | First-use walkthrough — up and running in 5 minutes |
| **[TROUBLESHOOTING.md](TROUBLESHOOTING.md)** | Common errors, platform-specific fixes, diagnostic tools |
| **[PROTOCOL-INFO.md](PROTOCOL-INFO.md)** | All 20+ protocol info dialogs — fields extracted, trigger ports |
| **[graph-scores.md](graph-scores.md)** | Graph view scoring — TCP Quality, Expert Info, Anomaly Score, TCP Window, High Risk |
| **[graph-layout.md](graph-layout.md)** | All 8 graph layout algorithms — how each works and when to use it |
| **[CHANGELOG.md](CHANGELOG.md)** | Full version history |

---

## License

GNU General Public License v2 — see [LICENSE](LICENSE).

## Acknowledgments

- **Wireshark development team** — for the outstanding dissector framework and plugin API that makes deep protocol inspection possible
- **Wireshark community** — for testing, feedback, and bug reports that shaped every release
- **AI-Assisted** — yes (Claude by Anthropic) — used for build system automation, installer scripting, cross-platform compatibility, protocol info dialogs, and documentation

---

**Built with ❤️ for the network analysis community** — [github.com/netwho/PacketCircle](https://github.com/netwho/PacketCircle)
