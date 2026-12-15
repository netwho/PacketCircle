# PacketCircle — Quick Start

Get up and running in under 5 minutes.

→ **Need to install first?** See [INSTALLATION.md](INSTALLATION.md) for full platform instructions.

---

## Step 1 — Get the installer & install

**No git?** Download the zip for your platform: **[⬇ macOS](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-macOS-universal.zip)** · **[⬇ Linux](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Linux-x86_64.zip)** · **[⬇ Windows](https://github.com/netwho/PacketCircle/raw/main/downloads/PacketCircle-v0.6.6-Windows-x86_64.zip)** — unzip it and run the installer inside. No account needed.

**git users:** `git clone https://github.com/netwho/PacketCircle.git`

Then run the installer for your platform and follow the prompts. Always choose **v.0.6.6** (latest). v.0.4.7 is the last v0.4.x release.

| Platform | From the `installer/` folder |
|---|---|
| **macOS** | `cd macos-universal && chmod +x install.sh && ./install.sh` |
| **Linux** | `cd linux-x86_64 && chmod +x install.sh && ./install.sh` |
| **Windows** | `cd windows-x86_64` → double-click `install.bat` |

Restart Wireshark after installing.

---

## Step 2 — Open a Capture

Open Wireshark and load a PCAP/PCAPNG file, or start a live capture.

---

## Step 3 — Launch PacketCircle

Go to **Tools → PacketCircle**. The PacketCircle window opens alongside Wireshark.

---

## Step 4 — Explore the Circle

- **Nodes** around the circle = network endpoints (IP or MAC addresses)
- **Arcs** between nodes = communication pairs
- **Arc color** = highest-priority protocol observed on that connection
- **Arc thickness** = traffic volume (packets or bytes, your choice)
- **Dotted alternating-color arc** = connection uses both TCP and UDP
- **Conversation list** on the left = every pair; hover a row to highlight its line on the circle

---

## Step 5 — Interact

| Action | Result |
|---|---|
| **Hover** over a node | See IP, packet counts, destination ports, and service names |
| **Click an arc** in the circle | Open the connection panel at the right edge: per-port breakdown, TCP Quality grade, Expert Info counts (✕ or Esc closes it) |
| **Panel buttons** | **Filter** · **Follow TCP** · **TCP Details** · **TCP Stats** (six charts with axes: ACK round trip, segment size, gaps, data transferred, receive window, bytes in flight) · **Compare** with another conversation · the **protocol button** (e.g. HTTP, TLS, DNS) · **Score** |
| **Right-click** a port row in the panel | Apply display filter · Follow TCP stream · TCP Stats · Open protocol info dialog |
| **Check/uncheck** pairs in the list | Select which pairs are shown on the circle |
| **Select** rows in the list (Ctrl/Cmd/Shift-click) | Selected pairs turn orange on the circle |
| **Click "Filter"** | Apply a Wireshark display filter for the selected pairs |
| **Click "Clear Filter"** | Remove the display filter |
| **Click "PDF"** | Export the Detailed PDF report (A4 or US Legal, choose the sections) |

---

## Step 6 — Adjust the View

| Control | What It Does |
|---|---|
| **Top 10 / 25 / 50** | Limit the circle to the busiest N conversations |
| **Packets / Bytes** | Switch the metric for arc thickness |
| **Circle / Table / Graph** | Switch between circle visualization, flat table, and interactive topology graph |
| **MAC / IP** | Toggle Layer-2 (MAC) vs Layer-3 (IP) pair mode |
| **Protocol checkboxes** | Show/hide pairs by protocol type |
| **⚙ Settings** | Configure ntopng, Malcolm/Arkime, CA cert, reset defaults |

---

## Step 7 — Graph View

Switch to **Graph** view for a topology-based perspective:

- **Layout** — choose from 8 arrangements: Force-directed (organic clusters), Star (busiest host at centre), Circular, Grid, Cluster (by subnet), Concentric (most-connected inner), Hierarchical (External→Gateway→Server→Client), Radial
- **Edge color** — switch to TCP Quality, Expert Info, Anomaly Score, Response Time, Throughput, TCP Window or High Risk to spot problems at a glance
- **Node color** — Service/Port (what each host does), Role (internal/external), or Protocol
- **Legend** — lists the real protocols found in the capture (TLS, HTTP, SSH, DNS, SNMP, STP …); untick one to hide its connections
- **Hosts: Name | Address** — show names learned from the capture (DNS, NetBIOS, DHCP, TLS server name …) or raw addresses
- **Cipher strength**: the TLS and SSH windows and the PDF report rate every session Excellent, Good, Weak or Suspicious, with the reason
- **TLS and elliptic curves**: for each connection the TLS info dialog flags key exchange, certificate key and signature that use elliptic curves, with P-256 highlighted, and the size of RSA certificate keys (below 2048 bits is marked weak). Tick **Cryptography (EC / P-256)** in the PDF dialog for one row per TLS session
- **Process**: the conversation panel shows `Process: name (pid)` when the capture has process information. On macOS capture with `sudo /usr/sbin/tcpdump -i pktap,en1 -P -w capture.pcapng` (Wireshark's dumpcap/tshark drop it)

![Process in the connection panel](screenshots/packetcircle-process-info.png)

![TLS Information with the Elliptic-Curve Cryptography block](screenshots/packetcircle-tls-crypto.png)

![Cryptography section of the PDF report](screenshots/packetcircle-ecc-report.png)

- **Right-click the pair list** — Select All / Select None / Invert Selection / Select Search Results

---

## Tips

- **Search by protocol**: Type `TLS`, `SSH`, `SMB`, `FTP`, `SNMP`, `Telnet`, `NBNS`, `VoIP`, or any other protocol keyword to highlight all matching pairs instantly.
- **Deep protocol inspection**: Click a connection, then the protocol button in the panel (or right-click a port row) → protocol info dialog. FTP shows credentials. TLS shows certificates. DNS shows resolved names. 20+ protocols supported.
- **Isolate a conversation**: Right-click the pair list → Select None, check the pair you want, click Filter — Wireshark zooms in on that conversation.
- **Bidirectional filtering**: Click the ↔ arrow on a pair row to cycle to → (A→B only) or ← (B→A only) before applying the filter.
- **Wi-Fi captures**: If your capture is from a wireless monitor interface, the circle color-codes connections by RSSI signal quality.
- **PDF report**: Click **PDF** at any time, switch **A4** or **US Legal**, untick the sections you do not need and save. The Detailed report has capture facts, hosts, IP pairs, ports, protocols, TCP analysis and Expert findings, one section per page (the optional **Cryptography (EC / P-256)** section is off by default). Cover fields are set in **Settings → Configure Reports…**.
- **Graph view**: Switch to Graph → Hierarchical to instantly see if any client is bypassing gateways. Use Anomaly Score edge coloring to find port scans and exfiltration at a glance, or TCP Quality to find struggling TCP connections.
- **Why is it slow?**: Open a connection, click **Score** to see which penalties lowered its TCP Quality, then **Compare** it with a healthy conversation to the same server.
- **Select pairs**: Right-click the pair list to Select All, Select None, or Invert Selection — then click Filter to apply a Wireshark display filter for exactly those conversations.

---

## Uninstalling

Re-run the installer and choose **u) Uninstall**, or remove the plugin file manually:

```bash
# macOS
rm -f ~/.local/lib/wireshark/plugins/4-6/epan/packetcircle.so ~/.local/lib/wireshark/plugins/5-0/ui/packetcircle.so

# Linux
rm -f ~/.local/lib/wireshark/plugins/*/epan/packetcircle.so ~/.local/lib/wireshark/plugins/*/ui/packetcircle.so
```

```powershell
# Windows
Remove-Item "$env:APPDATA\Wireshark\plugins\4.6\epan\packetcircle.dll", "$env:APPDATA\Wireshark\plugins\5.0\ui\packetcircle.dll" -ErrorAction SilentlyContinue
```

The installer's uninstall can also delete the saved settings (`~/.PacketCircle`).

Restart Wireshark after uninstalling.

---

→ **Something not working?** See [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
→ **Full feature reference:** [FEATURES.md](FEATURES.md)
→ **Protocol info dialogs:** [PROTOCOL-INFO.md](PROTOCOL-INFO.md)
