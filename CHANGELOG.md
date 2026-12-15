# Changelog

All notable changes to PacketCircle will be documented in this file.

## [0.6.6] - 2026-12-14 — Cipher strength ratings, TLS version and process badges

### Fixed

- A conversation whose other direction was outside the Top N showed only one direction in the connection panel (packet and byte counts, ports, processes, Quality score) and was drawn as a dashed one-way line. Both now use all traffic in the capture
- Linux, Wireshark 4.2: the plugin referred to `tvb_get_uint8`, which 4.2 does not have, so Wireshark
  could not load it (also in 0.6.5).

### Connection panel

- The TLS version and the process are shown as coloured badges. Without a Server Hello in the
  capture, TLS 1.2 records show as "TLS 1.2 / 1.3".

### Cipher strength ratings (TLS, SSL, SSH), same rules as PacketCircle Native

- Every session is rated Excellent, Good, Weak or Suspicious (green to red), with the reason whenever it is not Excellent (new `src/pc_cipher.cpp`).
- PDF report: the section is now "Cryptography and cipher strength", with rating counts, a legend, a rating per TLS and SSH session and the list of reasons.
- TLS Information and SSH windows show a Cipher Strength block. SSH negotiation is read from both KEXINIT messages.

- `secp256k1` and `brainpoolP256r1` are no longer flagged as P-256 (in TLS Information and the report).
  They are still listed as elliptic curves.
- Only P-256 is flagged: other elliptic curves show a grey "EC" instead of amber, in TLS Information and
  the report. Amber still marks RSA keys below 2048 bits.
- The report's Cryptography section states that, as of the build date, there is no public proof that
  P-256 has been broken.

## [0.6.5] - 2026-12-09 — RSA key size (TLS)

- TLS Information shows the **RSA key size** of each certificate ("RSA 2048"); keys below 2048 bits are
  marked as weak. The Elliptic-Curve Cryptography block's Certificate key row gives the size too.
- The report's Cryptography section shows the size in the Certificate key column (amber below 2048 bits)
  and has a new card "RSA certificate keys" with the count and how many are below 2048 bits.
- Checked with a 2048-bit RSA certificate; as in 0.6.4, TLS 1.3 certificates are encrypted and not visible.

## [0.6.4] - 2026-12-09 — TCP Stats charts, host names, higher-level protocols, EC / P-256 detection

### TCP Stats
- Six charts in two rows instead of four: ACK round trip, payload per segment, gap between data
  segments, data transferred, **receive window** (new) and **bytes in flight** (new).
- Every chart has a y-axis with values and units, gridlines, and an x-axis in seconds since the first
  packet; all six share the same time range. Byte axes step in whole B / KB / MB.
- Per-sample values are drawn as dots instead of a filled line, so quiet stretches no longer show as
  long diagonal ramps. Round trip and gaps switch to a log scale (marked "log scale") when a few
  outliers would flatten everything else.
- Client → server and server → client in their own colours with a legend; the window chart shows
  each side's advertised window (scaled) with zero-window moments marked in red; bytes in flight
  per sender with retransmissions marked in red.
- Pointing at a chart shows the value and time of the nearest point.
- Clearer descriptions ("Time from a data segment to the ACK that covers it · 180 measurements") and
  a note under the charts explaining the time axis and which side is the client. Empty charts say why
  (e.g. bytes in flight needs both directions in the capture).
- Summary text: "95% within" and "slowest" for round trips, receive window range per side with
  zero-window count, largest bytes in flight per direction, and a note why Wireshark's retransmission
  count differs from the quality score's endpoint retransmissions.
- Window title shows host names with their addresses.

### Host names
- New **Hosts: Name | Address** control in the control bar (saved between sessions).
- Names learned from the capture during the normal analysis pass, ranked as in PacketCircle Native:
  DNS answers (A / AAAA / PTR) > LLMNR > mDNS > NetBIOS name service, NetBIOS browser announcements
  and DHCP host names > TLS server name and HTTP Host. Wireshark's own name resolution still comes
  first when it gives a name. GUID-style mDNS names and service records are ignored.
- Used in the circle, conversation list, Graph view, connection panel, TCP Stats and the PDF report.
- The conversation list shortens host names by dropping the domain first ("excellent-client.lab" →
  "excellent-client"); hovering a row shows the full names with their addresses.

### Higher-level protocols in the legend
- The protocol legend no longer has fixed categories: it lists the **real protocols found in the
  capture**, most conversations first (TLS, HTTP, SSH, SMB, Kerberos, DNS, SNMP, STP, ARP, TCP, UDP ...),
  each with its circle colour and a checkbox. A protocol that is in the capture but not among the
  conversations currently shown (Top 10/25/50) is greyed out with a dash. The list scrolls when it is long;
  hovering an entry shows how many conversations use it.
- Protocols are recognised from what Wireshark actually decoded, not from port numbers, so TLS on 8443
  or SSH on 2222 is found too: TLS, DTLS, QUIC, HTTP, SSH, SMB, RDP, FTP, Telnet, Kerberos, LDAP, SQL,
  SMTP, IMAP, POP3, SIP, RTP, LLMNR, NBNS, SSDP, DHCPv6, SNMP, Syslog, NTP, RADIUS (plus DNS, mDNS,
  DHCP, routing and bridge protocols as before). A conversation is listed under its main protocol, so
  unchecking TCP leaves the TLS conversations, and unchecking TLS hides them.
- Circle colours, the protocol list, the search box and the "Raw TCP" score hint follow the new names.
- The connection panel's protocol button and the context-menu entry now also work for non-standard
  ports, using the protocol detected on that port.

### Process name
- The **conversation (connection) panel** now shows the **process** on the capturing host behind a
  conversation ("Process: curl (pid 3321)") when the capture carries process information. Several
  processes are listed together (macOS also attributes some packets to `kernel_task`, which is hidden when a real process is listed). Hidden when the
  capture has none.
- How to capture it on macOS: Wireshark's own tools (dumpcap, tshark) drop the PKTAP metadata, Apple's
  tcpdump keeps it: `sudo /usr/sbin/tcpdump -i pktap,en1 -P -w capture.pcapng`. Wireshark shows it as
  `frame.darwin.process_info`.

### EC / P-256 detection (TLS)
- TLS Information shows the **key exchange** (TLS 1.3 key share group or TLS 1.2 ServerKeyExchange
  curve), the **public key of each certificate** (EC curve or RSA) and a new
  **Elliptic-Curve Cryptography** block: key exchange, certificate key and signature each flagged
  as EC or highlighted as **P-256** (secp256r1 / prime256v1, including hybrid groups that contain it).
- EC use is reported **per connection**, in the TLS Information dialog and in the report, so you can see
  which cryptography each conversation actually uses (useful for an inventory of what is in use today).
- New report section **Cryptography (EC / P-256)**: one row per TLS session with key exchange,
  certificate key, signature and an EC / P-256 flag, plus counts. Off by default; tick it in the PDF
  dialog. In the Summary report it appears as a short block when ticked.
- In TLS 1.3 the certificate and the handshake signature are encrypted, so only the key-exchange group
  is visible there unless the capture has decryption keys; the panel and report say so.
- Fixed: the TLS version could show "TLS 1.0" (the record-layer value of a ClientHello) and the
  signature algorithm could show the last entry of the ClientHello's offered list; both now come from
  the ServerHello / ServerKeyExchange. Certificate chains are found again with Wireshark 5.

### PDF dialog
- The PDF dialog no longer asks for a report type: the report is always the **Detailed** one; the sections are
  still ticked or unticked in the dialog. Paper size is a two-button switch (**A4** | **US Legal**) instead of a
  drop-down.

### Testing
- `PC_UI_AUTOTEST=1` together with `PC_REPORT_AUTOTEST=<folder>` also saves pictures of the window
  with names and with addresses, the connection panel and the TCP Stats dialog of the busiest TCP
  conversation, then quits. `PC_AUTOTEST_PAIR=<address>` picks the conversation and
  `PC_AUTOTEST_TLS=1` also saves the TLS Information dialog; `PC_AUTOTEST_PDFDLG=<file.png>` saves the PDF dialog.

## [0.6.3] - 2026-12-08 — New PDF report (modelled on PacketCircle Native)

### PDF report
- The **PDF** button opens a dialog with the report type, the sections to include and the paper size;
  the default file name is `<capture>_report_<type>_<date>.pdf`. Cover fields stay in
  Settings → Configure Reports; the last report type is remembered.
- Three report types, portrait A4 or US Legal, with a light print-friendly layout, a running header and
  footer and "Page N of M":
  - **Summary**: cover, the circle and an "At a glance" page — capture facts, top hosts, top protocols,
    busiest conversations, TCP health with the conversations to look at first, Expert findings, summary cards.
  - **Detailed**: one section per page — capture file summary (path, size, SHA-256, format, link type,
    time span, display filter, ports seen, Expert totals), communication circle with protocol legend,
    top hosts by packets and bytes, top IP pairs (both directions merged, TCP Quality grade and score),
    port analysis with service names, protocols (bytes by protocol, conversations by main protocol),
    TCP analysis (ACK RTT median/p95, handshake RTT, SYN/FIN/RST, every retransmission and sequence
    counter, grade distribution, smallest receive windows, conversations to look at first, busiest TCP
    conversations), Expert findings (totals per severity, a card per finding type with what it means and
    when it is often harmless, warnings and errors per conversation) and a closing summary.
  - **Field guide**: the detailed report plus a "Source / Data / How to read" note on every section and
    a glossary with page references.
- The cover lists the contents with page numbers. Report data covers all conversations of the capture,
  not only the Top-N shown on screen; the circle page shows the view as it was on screen.
- Replaces the old 3-page landscape report. New source files `pc_report.cpp` / `pc_report.h`.

### Testing
- Test hook: with `PC_REPORT_AUTOTEST=<folder>` set, PacketCircle opens once the capture has loaded,
  writes one report of each type to that folder and quits Wireshark (`PC_REPORT_AUTOTEST_KEEP=1` keeps
  it open). Inactive when the variable is not set.

## [0.6.2] - 2026-12-07 — macOS 14.4 fix

### Fixed
- **macOS:** the v0.6.1 binaries required macOS 26, so on macOS 14 and 15 Wireshark did not load
  PacketCircle. The v0.6.2 binaries (Wireshark 4.6 and 5.0, Intel + Apple Silicon) need macOS 14.4,
  the same as Wireshark 4.6 and 5.0 themselves.

### Changed
- Rebuilt for all platforms with the version set to 0.6.2; no functional changes from v0.6.1.
- INSTALLATION.md lists macOS 14.4 (Sonoma) as the minimum.

### Linux installer (in the v0.6.2 Linux zip, updated after release)
- Finds every Wireshark installation, not just the first one on PATH: system packages, `/usr/local`,
  builds in `~/.local/opt/*` and `/opt/*`, and launchers in `~/.local/bin` (e.g. `wireshark5`). With
  more than one version (e.g. the system 4.6 and a self-built 5.0) it asks which one to install for.
- Checks each installation's own plugin folder too (`tshark -G folders`), so old copies there are
  listed and can be removed.
- With several Wireshark versions, **u** uninstalls PacketCircle from the selected one only and
  **r** removes it from all of them; the saved preferences are only offered for removal with **r**.
- New option `--wireshark <binary | launcher | install folder>` to use one specific Wireshark.
- **Fixed:** always installs to `<major>.<minor>/` (e.g. `4.6/`). The old installer could reuse an
  existing `4-6/` folder, which only the macOS app reads, so Wireshark on Linux never loaded it.
  Copies in such folders, and binary plugins placed directly in `plugins/`, are now marked "not loaded".
- The ASK version check applies whenever any Wireshark 5 is installed, since all versions share
  the Lua plugin folder.

### macOS and Linux installers (in the v0.6.2 zips, updated after release)
- **Fixed:** `sh install.sh` stopped with "syntax error near unexpected token `<'". On macOS `sh` is
  bash in POSIX mode and on Linux it is dash; the installers now restart themselves under bash, so
  `sh install.sh`, `bash install.sh` and `./install.sh` all work.

## [0.6.1] - 2026-12-05 — Native-style Circle view

### Native-style Circle view (backport from the native app)
- Conversation list moved to the **left** of the circle (splitter state saved).
- Hovering a list row highlights the pair's line on the circle; the list supports multi-select
  (highlighted in orange on the circle) and the selection drives Filter / Apply Filter.
- Connection details are a **docked panel** at the right edge of the circle (Esc or ✕ closes it)
  with quality score/grade, expert counts and per-direction summary.
- Panel buttons: **Filter**, **Follow TCP** (native dialog, reassembled via Wireshark), **TCP Details**,
  **TCP Stats** (RTT, throughput and sequence charts, percentiles) and **Compare**.
- **Compare conversations**: diff of two conversations of the same capture (A reference, B suspect)
  with better/worse verdicts, "show differences only" and a summary.
- ACK round-trip time per connection collected from `tcp.analysis.ack_rtt`.
- **Protocol button** in the connection panel, named after the detected protocol of the selected
  port (HTTP, FTP, DNS, TLS, SSH, SMB, …); opens that protocol's analysis. Shown only when
  PacketCircle has an analysis for the protocol.

### Installers (macOS, Linux, Windows)
- List every plugin of ours found in all Wireshark version folders (PacketCircle, WS-PluginManager,
  PacketSanitizer Pro, PacketReporter Pro, ASK and our other Lua plugins) with its status (loaded, other Wireshark
  version, wrong folder for Wireshark 5, inactive copy) and offer to remove any or all of them.
- Install the build that matches the detected Wireshark (epan plugin on 4.x, UI plugin on 5.x) and
  offer to remove other PacketCircle copies the same Wireshark would load.
- Uninstall removes every PacketCircle copy and optionally the saved preferences (~/.PacketCircle).
- The Graph View (beta) is now part of the default **Full** feature set; **Without Graph View** leaves it off
  and removes an earlier opt-in. macOS clears the download quarantine flag;
  Windows writes settings.ini without a BOM.
- ASK (our Lua plugin) older than 0.2.8 is flagged on Wireshark 5, where it fails to load (Lua 5.5);
  the installers offer to update it to the bundled ASK 0.2.8 (`installer/common/ask/`, old file saved
  in `~/.ask/`) or, on Wireshark 5, to remove it.
- Windows release binaries are named per Wireshark series like on Linux: `packetcircle-ws46.dll`,
  `packetcircle-ws50.dll` (the installer still reads `packetcircle.dll` from older releases).

### Performance
- Conversation dialogs (TCP Details, TCP Stats, Follow TCP, Compare, UDP Details and the protocol
  analyses such as HTTP, FTP, DNS, TLS, L2) no longer re-dissect the whole capture: the main pass
  records each conversation's frame numbers and the dialogs dissect only those
  (about 10 s → near-instant on a 20k-packet mixed capture). ARP and DHCP still scan the capture.
- Compare reuses each side's results while switching port or "Show differences only".

## [0.6.0] - 2026-12-04 — Wireshark 5.0 support, TCP Quality score, Expert Info

### Wireshark 5.0
- Builds as a **UI plugin** on Wireshark 5.x (plugin_if moved to libuiqt_plugin); still an epan plugin on 4.x.
  Install folder on 5.x: `plugins/5-0/ui/` (macOS) / `plugins/5.0/ui/` (Linux, Windows).
- Fixed: 4.6 API checks used `VERSION_MINOR >= 6`, which selected pre-4.6 code on 5.0.
- `tvb_get_guint8` (removed in 5.0) replaced; Qt 6 is the default (5.0 dropped Qt 5 and `USE_qt6`).

### TCP Quality score (replaces the heuristic "TCP Health")
- 0–100 score per connection (both directions) from Wireshark's TCP analysis:
  100 minus abrupt reset (−40), endpoint retransmission rate (−2.5 per 1 %, max −40),
  zero-window events (−4 each, max −25), SYN→SYN/ACK time (>100/200/500 ms: −5/−15/−30).
  Grades: Excellent 80+, Good 60+, Fair 40+, Poor.
- Retransmissions are classified: endpoint retransmission (same SEQ, new IP ID),
  capture duplicate (same SEQ and same IP ID — SPAN/tap artefact, not penalised),
  spurious. Gap-filling segments that Wireshark labels "retransmission" are shown but not penalised.
- Resets classified as refused / abrupt / web teardown (HTTP(S) RST after the response, not penalised);
  unanswered SYNs and unexpected FINs counted.
- Score dialog (Score button, now available in Circle, Table and Graph view) shows every penalty,
  how it is calculated and all TCP analysis counters.
- RST/SYN segments with window 0 no longer count as zero-window stalls in the TCP Window view.

### Wireshark Expert Info
- Expert items (error / warning / note / chat) collected per connection from the packet tree.
- New Graph edge colour **Expert Info** (worst severity); tooltips list the top messages.
- Score dialog lists expert messages by severity and count with a short explanation of common
  ones, and a link that applies a display filter for the connection's expert packets.

### Other
- Fixed possibly-uninitialised `has_filter` / `filtered_count` on the error path of the analysis.

### Performance
- Opening a connection or Score dialog no longer re-dissects the whole capture: ACK round-trip times
  (`tcp.analysis.ack_rtt`) are collected during the main analysis pass. RTT now covers all TCP traffic
  between the two hosts instead of only the busiest port.

## [0.5.4] - 2026-06-02

UI refresh — the plugin's chrome now matches its Wireshark host and reads as one
cohesive app. No functional/analysis behaviour changed; this release is visual.

### Changed
- **Toolbar accent pulled from Wireshark** — Every accent (selected segment, active states, focus rings, menu/legend selection) now uses the host palette's highlight colour (`QPalette::Highlight`), read at runtime, instead of a hardcoded `#0078d4`. PacketCircle automatically matches whatever blue Wireshark uses, on any theme or platform.
- **Row 1 segmented controls → pill tracks** — The Top / Metric / View / Mode groups are now rendered as recessed "tracks" containing borderless chip buttons (selected chip = accent fill). The ⚙ and ? buttons are round ghost buttons with an accent ring on hover.
- **Context menus restyled** — All right-click popup menus now share one themed stylesheet: rounded card, inset accent-pill selection (no more full-bleed bar), uppercase-friendly sections and hairline separators. A **light-theme stylesheet was added** — previously menus fell back to the native look in light mode.
- **Graph-view legends are now cards** — Both the node (bottom-left) and edge (bottom-right) legends sit on rounded dark cards with a styled header (accent dot + uppercase title + hairline). The node legend previously had no background at all (text overlapped the graph) and no title; it now has both, with the title reflecting the active Node mode. Active-filter selection is an accent pill; cards size to fit their content and hint text.
- **Row 2 actions + filter field** — Action buttons (Filter / Clear / Reload / PDF / Send to NTOP / Send to Malcolm) gained outline icons. Thin dividers group the row (filter · data · integrations). The filter input is a rounded search field with a leading magnifier glyph. **Clear** now also empties the search field and reloads the data, returning the view to its full unfiltered state.
- **Row 3 graph controls** — Edge / Node / Layout selectors are now rounded "field chips" (uppercase key label fused with the dropdown). Their popups are forced to Qt's `QListView` so macOS honours the dark theming (the native popup ignored stylesheets), styled to match the context menus, and **widened to fit the longest item** so entries like "Service / Port" and "Force-directed" are never truncated. Re-layout gained a ↻ icon; Zoom (− 1:1 +) is now a recessed pill.
- **Toolbar icons drawn in-process** — Outline icons are rendered with QPainter (no QtSvg dependency added); the `.so`/`.dll` stays free of extra library dependencies.
- **Version bumped to v0.5.4** — `CMakeLists.txt` `set_module_info` updated to `0 5 4 0`; `PC_VERSION` constant updated to `v.0.5.4`; installers and docs updated from v.0.5.3 to v.0.5.4.

### Fixed
- **Anomaly Score breakdown: "packets/port" factor showed literal `%.1f`** — The scan-rate factor used a C `printf` specifier (`%.1f`) inside `QString::arg()`, which only understands Qt `%1` placeholders, so the value was never substituted and the popup displayed the literal text "%.1f packets/port — rapid scan rate". Fixed to use `%1` with Qt numeric formatting (`'f'`, 1 decimal).
- **Installers: "Installed now: unknown version" for v0.5.x plugins** — All three installers (Linux/macOS/Windows) detected the installed plugin version by scanning the binary for the literal `PacketCircle v.X.Y.Z`. Since v0.5.0 the version is composed at runtime (`"PacketCircle %1"` + `PC_VERSION`), so that contiguous string no longer exists and detection silently failed (only legacy v0.4.x binaries matched). Fixed to anchor on the standalone `v.N.N.N` token, which is present in every build.

- AI-Assisted: yes (Claude) — full UI restyle (toolbar pill, palette accent, menus + light theme, legend cards/headers, row 2 icons + search field, row 3 field chips + zoom pill + combo popups), anomaly-score label fix, version bump, installer + doc updates

## [0.5.3] - 2026-05-21

### Changed
- **Graph view: default layout is now Star** — When the graph is first opened, it starts in Star layout (busiest node at centre) instead of Force-directed. The Layout selector now correctly reflects the active layout on open. All layouts remain selectable.
- **Graph view: Edge / Node / Layout settings persisted** — The three graph toolbar selectors (Edge color, Node color, Layout) are now saved to `~/.PacketCircle/settings.ini` under `[Graph]` and restored on next launch.
- **Graph legend hint text** — "click row to filter" replaced with "Click Protocol to select" (node legend) and "Click Edge to filter" (edge legend). Font size increased from 6 pt to 9 pt for readability.
- **Version bumped to v0.5.3** — `CMakeLists.txt` `set_module_info` updated to `0 5 3 0`; `PC_VERSION` constant updated to `v.0.5.3`.

### Fixed
- **macOS: SIGSEGV crash on Wireshark exit** — Wireshark's `epan_cleanup()` called `g_module_close()` on the plugin DSO before `QApplication::~QApplication()` finished tearing down Qt's accessibility cache. The cache then accessed the plugin's vtable in unmapped memory, producing a `SIGSEGV` in `QAccessibleCache::~QAccessibleCache()`. Fix: the plugin now calls `dlopen(..., RTLD_NODELETE)` on itself at registration time, keeping the mapping valid through the full Qt teardown.
- **Linux installer: uninstall blocked by missing binaries** — The prerequisite binary check ran before the action menu, causing the installer to exit early when only `install.sh` was present without binary directories. Uninstall no longer requires installer binaries to be present.

- AI-Assisted: yes (Claude) — default layout, settings persistence, legend text, macOS crash fix, Linux uninstall fix, version bump, documentation

## [0.5.2] - 2026-05-01

### Added
- **Settings redesign** — The ⚙ Settings button now opens a single unified **Settings window**. A section selector at the top lets you switch between: Integration, Internal Networks, Performance, Graph Thresholds, Wi-Fi Thresholds, Reports, and About. The window automatically resizes to fit the selected section. Reset All and Close are in the footer.
- **Wi-Fi Thresholds groups** — New "Wi-Fi Thresholds" section in the Settings window (visible in all modes; takes effect in Wi-Fi monitor mode). Mirrors the Graph Thresholds group system: a built-in **Default** group (Excellent ≥ −60, Good ≥ −65, Fair ≥ −70 dBm) plus unlimited custom groups. Changes update the RSSI legend, quality labels in the pair list, node/edge colours in the circle, and the RSSI legend in PDF reports immediately.
- **CA Certificate on its own row** — In Settings → Integration, the CA Certificate option is now a dedicated row (not bundled with ntopng), ready for use with future integrations.
- **Graph view: beta opt-in toggle** — Graph view is now hidden by default. QA volunteers can unlock it by adding `EnableGraphView=true` under `[Beta]` in `~/.PacketCircle/settings.ini`. No UI changes for standard users; the Graph button is simply absent until opted in.
- **Graph node colour: Function mode** — New `Node: Function` colour mode classifies each node by the service category it provides (based on destination ports only — i.e. ports the host *receives* connections on). Categories and colours:
  - **Remote Access** (crimson) — RDP (3389), VNC (5900–5902), SPICE (5930), Citrix ICA (1494/2598), AnyDesk (7070)
  - **Interactive Shell** (orange) — SSH (22), Telnet (23), rsh/rexec/rlogin (512–514)
  - **Messaging** (teal) — SIP (5060/5061), XMPP (5222/5223), IRC (6667/6697), STUN/TURN (3478/3479), MQTT (1883/8883)
  - **File Transfer** (green) — SMB (445/139), NFS (2049), FTP (21/20), TFTP (69), rsync (873)
  - **Other** (grey) — nodes that do not match any category above
  - This is a separate mode from `Node: Role (Int/Ext)`; the Role mode continues to colour nodes purely by network role (internal/external/broadcast/Layer-2).
- **Graph edge colour: High Risk mode** — New `Edge: High Risk` option colours connections by the highest-risk port observed:
  - **Critical (deep red)** — Telnet, FTP/FTP-Data, rsh/rexec/rlogin, TFTP, native X11 (6000–6063), VNC
  - **High (orange)** — RDP (3389), WinRM (5985/5986), AnyDesk (7070)
  - **Elevated (yellow)** — SSH (22), MQTT unencrypted (1883), SNMP (161/162)
  - **VPN/TOR (violet)** — OpenVPN (1194), WireGuard (51820), L2TP (1701), IKE/IPSec (500/4500), TOR (9001/9030/9050/9150)
  - **Normal (grey)** — all other traffic
  - Hovering an edge in High Risk mode shows a tooltip listing detected risk signals by name.
- **Graph cluster layout: context-aware grouping** — When Layout is set to Cluster, the grouping key automatically adapts to the active node colour mode:
  - `Node: Function` → clusters by service category (Remote Access / Interactive Shell / Messaging / File Transfer / Other)
  - `Node: Role` → clusters by network role (Internal / External / Broadcast+Multicast / MAC+Layer-2)
  - All other modes → clusters by subnet (original behaviour)
- **Graph cluster: Ctrl+drag to reposition** — Hold Ctrl and drag inside any cluster's bounding box to move the entire cluster group as a unit. The dragged cluster is highlighted with a solid bright border while held. Pairs that cross cluster boundaries remain connected regardless of cluster position.
- **Graph legend: spacing above hint text** — Added 6 px gap between the lowest legend item and the "click row to filter" hint below it, preventing overlap at small font sizes.

### Changed
- **Version bumped to v0.5.2** — `CMakeLists.txt` `set_module_info` updated to `0 5 2 0`; `PC_VERSION` constant in source updated to `v.0.5.2`.
- **RSSI quality labels now dynamic** — Pair list "Signal" column quality labels (Excellent / Good / Fair / Poor) and the RSSI legend use the active Wi-Fi Threshold group instead of hardcoded dBm boundaries.
- **Help text updated** — Wi-Fi section now references the configurable RSSI bins and mentions Settings → Wi-Fi Thresholds.
- **Pair list arrows: ASCII for cross-platform consistency** — Direction arrows changed from Unicode double-stroke `⇒ ⇔ ⇐` to ASCII ` --> ` / ` <-> ` / ` <-- `. Fixes a Windows rendering issue where `⇐` had a different glyph advance width in Consolas, causing the destination address to shift left by one character when the reverse direction was selected.

- AI-Assisted: yes (Claude) — Settings menu redesign, Wi-Fi Thresholds groups, dynamic RSSI legend, help update, version bump, beta toggle, Function node mode, high-risk edge mode, context-aware cluster layout, Ctrl+drag cluster, legend spacing fix, arrow fix

## [0.5.1] - 2026-04-15

### Added
- **3-page PDF report** — The PDF export has been completely redesigned. The report now spans three pages:
  - **Page 1 — Cover page**: PacketCircle logo centered on the page, large title "PacketCircle Report", configurable metadata fields (Company Name, Prepared by, Project, Comments, Date), and the GitHub URL at the bottom.
  - **Page 2 — Report page**: The currently active view (Circle, Table, or Graph) fills the left two-thirds of the page at high resolution. The right column shows the full communication pair list. A protocol legend (for Circle and Table views) or a graph legend explaining node colour, edge thickness, and node size (for Graph view) appears below the visualization.
  - **Page 3 — Explanation page**: Plain-language description of what the report shows, including view-specific interpretation guidance (circle node/edge colours and thickness; graph health scores, anomaly scoring, and threshold groups; table columns and sorting). Common sections cover the communication pair list, active filters, Top-N setting, and metric.
- **Configure Reports... dialog** (Settings → Configure Reports…): Configurable cover page fields — Company Name, Prepared by, Project, Comments — with a paper size selector (A4 / Legal). Default values: Company = Demo, Prepared by = John Doe, Comments = Demo Segment Analysis. Settings are persisted in `~/.PacketCircle/settings.ini` under `[Report]`.
- **Paper size selector**: A4 (210 × 297 mm) and Legal (8.5 × 14 in) both in landscape orientation.

### Fixed
- **TCP Window edge colors always gray** — `epan_dissect_new` was called with `create_proto_tree=FALSE` for non-Wi-Fi captures, so Wireshark never built a dissection tree and `tcp.window_size_value` fields were never populated. Fixed by always passing `TRUE, TRUE`; `epan_dissect_reset` frees the tree after each frame so peak memory cost is bounded to one frame.
- **TCP Window proto tree walker** — replaced the original `find_tcp_win_value` implementation (using `PNODE_FINFO` + `proto_tree_children_foreach`) with `find_tcp_win_node`, which uses `node->finfo` + `first_child`/`next` — the same pattern as the working Wi-Fi RSSI walker. The old approach did not traverse child nodes correctly in all Wireshark API versions.
- **Score Breakdown: TCP Window stats not shown** — added `getEdgeWindowStats()` to `GraphWidget` to expose the per-edge pre-computed window values; updated `setGraphScores()` signature to accept them; the Score popup now correctly shows min/max/avg window size and zero-window event counts for TCP connections.
- **Edge color dropdown off-by-one** — `onGraphEdgeColorChanged()` was mapping the raw combo box index to `EdgeColorMode`, causing every mode from "TCP Health" onward to apply the wrong color scale (selecting "TCP Window" showed TCP Health colors; "TCP Health" showed Anomaly Score colors; etc.). Fixed by reading `itemData(index).toInt()` instead of the index.

### Changed
- **Version bumped to v0.5.1** — CMakeLists.txt `set_module_info` updated; PDF footer now reports `v0.5.1`.
- **Installer redesigned** — macOS, Linux, and Windows installers now offer v.0.5.1 (latest, default) or v.0.4.7 (legacy), plus a **Standard** / **Experimental** feature set choice. Experimental writes `EnableGraphView=true` to `~/.PacketCircle/settings.ini`, enabling the beta Graph View without requiring a separate binary. Default path (press Enter twice) installs v.0.5.1 Standard.
- **In-app help updated** — Graph View section extended with TCP Window, High Risk, and Node: Function entries; Ctrl+drag cluster added to keyboard reference; PDF Export section updated to describe the 3-page format and Configure Reports dialog; Score Breakdown note added for TCP Window stats.

- AI-Assisted: yes (Claude) — 3-page PDF redesign, cover page, report config dialog, explanation page, TCP Window fixes, edge color fix, installer redesign, help + doc updates, version bump

## [0.4.7] - 2026-04-01

### Added
- **Table view: left-click opens Connection Details** — Clicking any row in the Table view now opens the same Connection Details popup that appears when clicking a circle arc in the Circle view. Previously the table was display-only; it is now fully interactive.
- **Table view: right-click context menu** — Right-clicking any table row shows a grouped context menu with two sections:
  - *Wireshark* — Apply Filter in Wireshark, Follow TCP Stream, TCP Throughput Graph, TCP Round-Trip Time Graph (TCP-only items are greyed out for UDP pairs)
  - *PacketCircle* — Protocol Information dialog for the top destination port (same 18 protocols as the circle-view popup), TCP / UDP Transport Details, Connection Details
- **Malcolm/Arkime: precise capture time window** — The Arkime sessions URL generated after a successful Malcolm upload now includes the actual first/last packet timestamps from the capture file (`startTime` / `stopTime` parameters with a 60-second buffer on each side). Previously the URL used no time filter. Requires at least one packet in the capture file.
- **`circle_vis_get_capture_time_range()`** — New C bridge function in `ui_bridge.cpp` that reads the first and last `frame_data.abs_ts` values directly from Wireshark's frame sequence, returning Unix epoch seconds.

### Changed
- **Connection Details popup context menu: grouped sections** — The right-click menu inside the Connection Details popup now uses `QMenu::addSection()` to separate *Wireshark* actions (filter, follow stream, throughput/RTT graphs) from *PacketCircle* actions (protocol info, transport details, supported protocols). Redundant separators removed.

- AI-Assisted: yes (Claude) — table view interactivity, right-click context menu, Malcolm time-range fix, bridge API, documentation

## [0.4.6] - 2026-03-18

### Added
- **New protocol information dialogs** — Ten additional right-click protocol info dialogs, each triggered only when the destination port matches. All results are filtered to the selected pair:
  - **LDAP / LDAPS** (ports 389, 636, 3268, 3269) — session summary, bind DNs, SASL mechanisms, search operations (base DN, scope, filter strings), modify/add/delete counts, result codes, request/response control OIDs
  - **SNMP** (ports 161, 162) — SNMP version (v1/v2c/v3), community strings, PDU type counts (GetRequest, GetNextRequest, GetBulk, SetRequest, Response, Trap, InformRequest), OIDs queried or reported, trap enterprise OID and generic/specific trap codes, error status codes
  - **Syslog** (ports 514 UDP/TCP, 601 TCP, 6514 TLS) — matched packet count, transports detected (UDP/TCP/TLS), severity breakdown (Emergency → Debug), facility breakdown (kern/user/mail/daemon/auth/cron/local0–7), last 20 messages with timestamp, severity, facility, and message text
  - **SSH / SFTP / SCP** (port 22) — key exchange algorithm negotiation (kex algorithms, host key algorithms), cipher and MAC algorithm pairs (client→server and server→client), compression algorithms, channel open/close counts and channel types (session, direct-tcpip, forwarded-tcpip); note: SSH payloads are encrypted, only handshake metadata is visible
  - **FTP** (ports 21, 20, 990) — auth result and credentials (username/password in cleartext), data transfer mode (PASV/PORT), FEAT server capabilities, all FTP commands with counts sorted by frequency (PASS highlighted in red), files and paths seen in RETR/STOR/NLST/LIST, chronological command log (up to 200 entries)
  - **Telnet** (ports 23, 992) — matched packet count, option negotiations (WILL/DO in green, WONT/DONT in amber), capabilities detected (Echo, Linemode, NAWS, Terminal Type, Authentication, Encryption), reassembled Telnet payload (up to 1 KB) in a monospace scrollable block
  - **NBNS — NetBIOS Name Service** (port 137 UDP) — query/response/registration/release/WACK/refresh counts, name→IP resolution table (deduplicated) from all responses
  - **NetBIOS Datagram Service** (port 138 UDP) — datagram type breakdown (Direct Unique, Direct Group, Broadcast, Error), source NetBIOS names with packet counts, destination NetBIOS names with packet counts
  - **NetBIOS Session Service (NBSS)** (port 139 TCP) — session request/confirm/reject/retarget/keepalive/message counts, calling↔called name pairs from session request packets
  - **SMB / DCE-RPC** trigger updated — port 139 TCP is now handled exclusively by the NBSS dialog; SMB info is triggered on ports 445 and 135 only
  - **TCP Transport Details** (any TCP pair) — transport-layer statistics for the selected pair/port: flags observed (SYN/ACK/FIN/RST/PSH/URG/ECE/CWR as colour-coded pills), window size min/max/avg, MSS from SYN options, negotiated TCP options (SACK Permitted, Timestamps, Window Scale with multiplier), RTT min/max/avg in ms from `tcp.analysis.ack_rtt`, retransmission and out-of-order packet counts. Available on every TCP connection via "TCP Transport Details…" in the right-click menu, alongside any port-specific application-layer dialog
  - **UDP Transport Details** (any UDP pair) — payload size statistics (min/max/avg bytes per datagram, derived from `udp.length − 8`), traffic direction breakdown (A→B / B→A packet counts with percentages and an ASCII asymmetry bar), datagram characteristic notes (fixed-size detection, fragmentation risk warning for datagrams > 1472 bytes). Available on every UDP connection via "UDP Transport Details…" in the right-click menu
- **ntopng Integration** — Send the current capture file to a ntopng instance for deep traffic analysis. Configure host URL and credentials via the Settings menu (⚙). The "Send to NTOP" button is shown only when ntopng is enabled in settings
- **Malcolm / Arkime Integration** — Upload the current PCAP directly to a Malcolm/Arkime instance via multipart POST with `tags=PacketCircle`. After a successful upload, automatically opens the Arkime sessions view pre-filtered with a time range and `expression=tags==PacketCircle`. Post-upload dialog notes that Malcolm processes PCAPs in the background and advises to reload the browser if results are not immediately visible
- **Settings Menu** (⚙ gear icon) — Consolidated settings dialog next to the help button covering:
  - Enable/disable ntopng integration (controls "Send to NTOP" button visibility)
  - "Configure ntopng…" button (host, credentials, SSL settings)
  - Enable/disable Malcolm / Arkime integration (greyed out — not yet implemented)
  - "Configure Local CA Certificate…" for custom SSL certificate verification
  - **Reset All Settings to Defaults** — confirmation dialog, removes the INI preferences file, resets window size and all toggles to factory defaults

### Changed
- **Protocol info menu** — Context menu options are greyed out with the required port shown in parentheses when not applicable to the selected connection. Port 139 TCP now dispatches to the new NBSS dialog instead of SMB
- **Settings persistence** — ntopng and Malcolm enabled/disabled state is now saved in the INI preferences file under `[Integrations]`

### Fixed
- **Malcolm upload tags** — Uploads now include a `tags=PacketCircle` multipart field so uploaded sessions can be isolated in the Arkime session browser using the `tags==PacketCircle` filter expression
- **Malcolm Arkime URL** — Sessions URL now includes `&expression=tags%3D%3DPacketCircle` for accurate post-upload session filtering

- AI-Assisted: yes (Claude) — all ten new protocol info dialogs, ntopng integration, Malcolm/Arkime integration, settings menu, NBNS/NBDGM/NBSS packet_analyzer extractors, TCP/UDP transport details dialogs, fvalue_t opaque-pointer compat fixes, documentation

## [0.4.4] - 2026-03-15

### Added
- **Protocol-info keyword search** — The search bar now accepts friendly keywords for every protocol that has a protocol information popup. Typing the keyword highlights all pairs using that protocol and supports "Not in Top-N" full-buffer lookup. New IP-mode keywords: `TLS` / `SSL` / `HTTPS` (ports 443, 465, 993, 995, 8443), `HTTP` (ports 80, 8080, 8000, 8888), `SMB` / `CIFS` (ports 445, 139), `Kerberos` / `KRB` (port 88), `SMTP` / `email` / `mail` (ports 25, 465, 587), `IMAP` (ports 143, 993), `POP3` / `POP` (ports 110, 995), `SQL` / `MSSQL` (port 1433), `MySQL` (port 3306), `PostgreSQL` / `PGSQL` (port 5432), `VoIP` / `SIP` (ports 5060, 5061). New MAC-mode keyword: `MACsec` / `802.1AE` (EtherType 0x88E5).
- **Wireshark display filter fallback** — When a search term returns no PacketCircle results (either unrecognised keyword or zero pair matches), PacketCircle now asks whether to apply the query as a Wireshark display filter. The user is warned about potential additional processing time on large captures. If confirmed: the filter is applied to Wireshark, PacketCircle re-analyses the filtered packet set (400 ms delay), and the view is reloaded. If the filter produces no matching packets the message ":-( no packets found in the buffer" is shown. If the user declines, the search help dialog is shown instead.

### Changed
- **Search help dialog updated** — IP mode help now lists the new protocol-info keywords under a dedicated "Protocol info keywords" section. MAC mode help adds MACsec / 802.1AE. All modes show an explanatory note about the display filter fallback.
- **Installer paths** — Installer directories renamed from `installer-v.0.4.x/` to `installer/` for a cleaner repository layout. Old version binaries moved to `binary-backup/` per platform.

### Fixed
- **Linux: GLIBC_2.38 dependency on older distributions** — Binaries built on Ubuntu 24.04 (glibc 2.39) referenced `__isoc23_sscanf` and `__isoc23_strtoul` (C23 glibc 2.38 variants), causing a load error on Debian 12, Ubuntu 22.04, and similar distributions with glibc < 2.38. Root cause: `_GNU_SOURCE` (set by the Wireshark build system) implicitly enables `_ISOC2X_SOURCE`, which causes glibc 2.38+ headers to redirect `sscanf`/`strtoul` to their C23 variants. Fixed with a small `glibc_compat.c` shim compiled without `_GNU_SOURCE`, providing weak `__isoc23_sscanf` and `__isoc23_strtoul` wrappers that call the standard `vsscanf`/`strtoul`. The linker resolves these references locally, eliminating the GLIBC_2.38 requirement from the `.so`. All four Linux binaries (ws40 / ws42 / ws44 / ws46) are fixed.
- **Plugin version reported incorrectly** — `set_module_info` in `CMakeLists.txt` was not updated from v0.4.2, causing Wireshark's Help → About → Plugins list to show the wrong version. Now correctly reports v0.4.4.
- **Wireshark 4.0.x: Qt6 runtime required** — The pre-built ws40 binary links against Qt6 (Wireshark 4.0.x supports both Qt5 and Qt6 at build time; the shipped binary uses Qt6). Systems running Wireshark 4.0.x from a distribution package may not have Qt6 installed. The installer now detects this and provides the `libqt6widgets6` install command if needed.
- AI-Assisted: yes (Claude) — protocol-info keyword search, display filter delegation, glibc compat shim, search help updates, installer layout, CHANGELOG

## [0.4.3] - 2026-03-11

### Added
- **VLAN (802.1Q) Information Dialog** — Right-click any `0x8100` row in the MAC-mode protocol breakdown table to open a VLAN session summary. Shows: matched frame count, QinQ (double-tagged) frame count, DEI/CFI bit count, a VLAN ID table sorted by frame count (ID → frames), and a PCP (Priority Code Point) distribution with IEEE 802.1p class names (Best Effort, Background, Excellent Effort, Critical Applications, Video, Voice, Internetwork Control, Network Control).

### Fixed
- **Bug: MACsec dialog showed "no data" / "SecTAG fields not decoded"** — The MACsec extractor previously relied exclusively on `macsec.*` dissector fields from Wireshark's tree. When the MACsec dissector is inactive or the frame is only partially decoded, those fields are absent even though the EtherType `0x88E5` is present. Fixed with a TVB raw-byte fallback: when `eth.type == 0x88E5` is found but no `macsec.*` fields are decoded, the SecTAG is parsed directly from the packet bytes (TCI/AN byte, Packet Number, SCI). The per-frame walk context is now reset for each matched frame so the fallback flags do not carry over between frames. The `found` condition is relaxed to `matched > 0` so the dialog always opens when MACsec traffic is present.
- **Bug: MACsec dialog showed outdated / placeholder fields** — The dialog now displays meaningful data from the TVB fallback: E-bit (encryption enabled), SC-bit (SCI present), AN (Association Number) distribution table, Packet Number range (min / max), and SCI values with format explanation.

### Improved
- **MAC-mode popup: instant display with loading indicator** — The MAC-mode Connection Details popup now appears immediately with a "Scanning packets…" placeholder row instead of blocking the UI. A thin animated progress bar (5 px, blue gradient) indicates background scanning. Once the frame scan completes the placeholder is replaced by the real protocol breakdown table and the progress bar is hidden.
- **MAC-mode popup: dynamic window sizing** — After the protocol breakdown table is populated the popup resizes itself to fit the table content (capped at 300 px table height), removing unused whitespace for captures with few distinct EtherTypes.
- **MAC-mode popup: removed redundant "Apply Filter" button** — The per-row right-click context menu already provides "Apply Filter in Wireshark"; the separate button below the table was removed to reduce clutter.
- **Linux Wireshark 4.0.x support** — Added pre-built `.so` binary for Wireshark 4.0.x (built against 4.0.17 on Ubuntu 22.04 with Qt6). Required a source-level API compatibility shim (`PC_FI_VALUE` macro) to handle the `field_info.value` type change between WS 4.0 (`fvalue_t` struct by value) and WS 4.2+ (`fvalue_t*` pointer). Debian stable ships Wireshark 4.0.x in its package repository.
- **Linux binaries rebuilt** — Pre-built `.so` binaries for Linux x86_64 (Wireshark 4.0.x, 4.2.x, 4.4.x, 4.6.x) have been rebuilt from the v0.4.3 source and updated in the installer package. The unified installer now auto-detects all four series and offers only the versions compatible with the detected Wireshark release.
- AI-Assisted: yes (Claude) — VLAN dialog, MACsec TVB fallback + richer dialog, MAC popup UX improvements, Linux rebuild

## [0.4.2] - 2026-03-09

### Added
- **DNS Information Dialog** — Right-click any DNS connection (port 53 / mDNS port 5353) in the Connection Details popup to see a full DNS session summary: total packets, query/response counts, recursion desired flag, DNS-over-TCP detection, NOERROR/NXDOMAIN/SERVFAIL/REFUSED response code breakdown, query type histogram (A, AAAA, CNAME, MX, TXT, SRV, PTR, …), top queried domains with per-name counts, resolved answer records (name → type → value), and NXDOMAIN names. Results are filtered to the selected pair only (IP addresses + port).
- **mDNS (port 5353) protocol detection** — mDNS traffic is now recognised as a distinct protocol in pair classification and the category search (IP mode), consistent with DNS at port 53.
- **DHCP protocol detection** — DHCP (ports 67/68) and GRE/ESP/AH/IKE tunnel protocols are now promoted to their protocol name instead of remaining "UDP" in pair classification, enabling accurate category filtering and search.

### Fixed
- **Bug: Category legend not updating after search** — When a search entered override mode (results outside Top-N), the protocol category checkboxes in the legend still reflected the pre-filter Top-N set instead of the matched pairs. Fix: `updateLegend()` is now called after `updateViews()` in `enterSearchOverrideMode()`, `exitSearchOverrideMode()` (clear-search path), and the Top-10/25/50 button handlers.
- **Bug: DNS / protocol-info dialogs showing data for entire trace** — The DNS extractor used `(void)addr_a; (void)addr_b;` and scanned the full capture regardless of which pair was clicked. Fixed by adding bidirectional address + port filtering (same pattern as TLS/HTTP/SMB), so the dialog now shows only traffic for the selected connection pair.
- **Bug: SIGSEGV crash in Connection Popup context menu** — During heavy frame scans (TLS, HTTP, SMB, Kerberos, Email, SQL, VoIP etc.), `circle_vis_pump_events()` processed Qt events mid-scan. A mouse-leave event restarted the auto-close timer, which fired and called `deleteLater()` while the popup was still scanning. The subsequent `hide()` call crashed with a Pointer Authentication (PAC) violation on ARM64. Fix: `m_contextMenuActive` is no longer reset after `menu.exec()` returns — it stays `true` throughout any action that involves a frame scan. Only the dismiss-only path resets it.
- **Bug: ARP/STP/LLDP search returned no results in MAC view** — The tap listener registered with `TL_REQUIRES_NOTHING` left `pinfo->current_proto` as "Ethernet" for L2-only protocols. The pair's `top_protocol` ended up as "Ethernet", so searching for "ARP", "STP", or "LLDP" matched nothing. Fix: added Priority 1.4 detection using `proto_is_frame_protocol(pinfo->layers, ...)` for ARP, RARP, STP, LLDP, LACP, CDP, VTP, EAPOL, EAP, and LLC — the same reliable technique used for ICMP since v0.4.1.
- **Bug: ICMP type label memory leak in `walk_icmp_proto_tree()`** — `g_hash_table_replace()` allocated a new key string with `g_strdup()` but `type_labels` still held a pointer to the old (now freed) key, creating both a memory leak and a potential use-after-free. Fix: replaced with `g_hash_table_lookup_extended()` + `g_hash_table_steal()` to update the count in-place using the original key pointer — no new allocation, no stale pointer.
- **Bug: Wrong type passed to `proto_is_frame_protocol()`** — The ICMP extraction function was passing `fdata->pfd` (a `GSList *`) where `wmem_list_t *` is expected, causing a compiler warning and potential misbehaviour. Corrected to `edt->pi.layers` which carries the same protocol stack information with the correct type.
- **Bug: EtherType hex search accepted but never matched** — The search bar accepted `0x0806`, `0x0800` etc. but could not match pairs because pairs store protocol names, not EtherType numbers. Removed the EtherType hex search entirely; protocol names (`arp`, `ipv4`, etc.) already work case-insensitively.

### Improved
- **"Not in Top-N" search dialog** — The confirmation dialog shown when search results fall outside the current Top-N view now uses an HTML `<ul>` list for the "If you continue:" bullet points, ensuring consistent indentation when text wraps, and is sized wide enough to fit all three bullets on single lines.
- **Protocol info dialogs: NULL guard after `epan_dissect_new()`** — All 16 extraction functions (TLS, HTTP, SMB, Kerberos, Email, SQL, VoIP, L2, STP, LLDP, LACP, EAP, MACsec, ARP, DHCP, ICMP) and the main analysis loop now check the return value of `epan_dissect_new()` and return an empty-but-valid result on OOM rather than crashing.
- **Eliminated ~93 per-packet debug log lines** — The tap callback and all extraction functions contained `LOG_LEVEL_WARNING` traces that fired on every packet (up to hundreds of thousands of calls on large captures). These have been removed or demoted to `LOG_LEVEL_INFO`/`LOG_LEVEL_ERROR` as appropriate, significantly reducing log noise and I/O overhead on large captures.
- **Version strings corrected** — `PLUGIN_VERSION_MINOR` in `circle_plugin.h` was stuck at 3 (should be 4). All five version locations now consistently report v0.4.2.
- AI-Assisted: yes (Claude) — crash fixes, L2 protocol detection, ICMP memory fix, NULL guards, debug log cleanup, version bump, documentation

## [0.4.1] - 2026-03-05

### Fixed
- **Bug: IPv6 display filters** — Wireshark rejected filters like `ip.src == 2001:db8::1` because `ip.src`/`ip.dst` only accept IPv4 addresses. `createFilterString()` now detects IPv6 addresses (by colon presence) and emits `ipv6.src`/`ipv6.dst` instead.
- **Bug: MAC address truncation ignored resize** — MAC addresses were always abbreviated to the fixed `aa:..ff` form regardless of available column width. They now pass through `truncateIPv6Address()` unchanged and are width-truncated by the same `truncateDisplayName()` path used for hostnames and IPv4 addresses, so the display adapts dynamically when the splitter is moved.
- **Bug: MAC/IP mode lost on restart** — Opening PacketCircle after saving MAC mode showed the correct button state but re-analysed the capture in IP mode. `circle_vis_open_window()` now passes `getUseMAC()` (restored from preferences before the window is shown) to `packet_analyzer_analyze()`, so the initial pair list always matches the saved mode.

### Changed
- **Bidirectional pairs collapsed to one row** — The connection pair list now shows a single row per bidirectional connection instead of two. The arrow between the two endpoints is a toggle: clicking the row (outside the checkbox) cycles the direction through **→** (apply filter for A→B only), **↔** (both directions, the default), and **←** (B→A only). The Wireshark display filter generated by "Apply Filter" respects the current arrow direction.

## [0.4.0] - 2026-02-25

### Added
- **Protocol Category Search** - Type a category name in the search field (`TCP`, `UDP`, `ARP`, `ICMP`, `Infrastructure`, `Unknown`) to highlight all pairs belonging to that category, then use "Select Results" to isolate them
- **Protocol Category → Pair List Sync** - Toggling protocol category checkboxes (e.g. TCP, UDP, Infrastructure) now also checks/unchecks the corresponding pairs in the pair list, enabling "Select Results" to work with protocol filtering
- **IGMP Multicast Detection** - IPv4 packets with multicast destinations (224.0.0.0/4) are now correctly classified as IGMP / Infrastructure instead of "Unknown"
- **Protocol Information Dialogs** - Right-click a connection in the Connection Details popup to access deep protocol inspection for seven protocol families:
  - **TLS/SSL Information** - Certificate details (subject, issuer, validity, SANs), negotiated cipher suites, TLS version, ALPN, SNI, JA3/JA4 fingerprints
  - **HTTP Information** - Request/response details including methods, status codes, URIs, content types, server headers, cookies, and user agents
  - **SMB/CIFS & DCE/RPC Information** - Share names, file operations, tree operations, named pipe access, DCE/RPC interface UUIDs, and operation names
  - **Kerberos Information** - Ticket details (TGT/TGS), client and server principals, realms, encryption types, pre-authentication data, and service principal names
  - **Email Information (SMTP/IMAP/POP3)** - Senders, recipients, subjects, server responses, authentication methods, IMAP mailbox operations, and POP3 commands
  - **SQL Database Information (MSSQL/MySQL/PostgreSQL)** - Queries, database/schema names, authentication details, server version, application name, command/response statistics, and error messages
  - **VoIP/SIP Information** - SIP Call-IDs, method/status code counts, From/To addresses, user agents, RTP payload types and SSRCs, RTP setup methods, and H.223 mux entries
- **Protocol-Aware Context Menu** - Connection popup context menu dynamically shows relevant protocol info options based on the destination port (e.g., TLS Info for port 443, SQL Info for ports 1433/3306/5432, VoIP Info for ports 5060/5061)
- **Reusable Dialog Helpers** - Extracted common UI helpers (`createInfoDialog`, `addHtmlTextEdit`, `renderHashCountTable`, `addCloseButton`, `addSorryPlaceholder`) for consistent protocol information dialog presentation
- AI-Assisted: yes (Claude) — protocol info dialogs, installer redesign (version selection, downgrade, uninstall), Linux build automation, documentation

## [0.3.2] - 2026-02-16

### Added
- **TCP Stream Statistics** - Connection popup context menu now includes TCP Throughput Graph and TCP Round-Trip Time Graph, launching Wireshark's built-in TCP stream analysis tools
- **Select Search Results** - New "Select Results" button that selects only the communication pairs matching the current search, deselecting all others
- **Theme-Aware UI** - Plugin automatically adapts to light and dark themes based on Wireshark/OS settings
- **Port Search** - Search bar supports TCP/UDP port queries (e.g., `TCP 443`, `UDP 53`) to highlight matching communication pairs
- **Name Truncation** - Long resolved hostnames in the pair list are truncated with "..." when space is limited

### Changed
- Help button enlarged (30x30) and right-aligned in the toolbar for better visibility
- Help dialog version corrected and updated with all new features
- Version bumped to 0.3.2

### Fixed
- IP fragment protocol classification no longer misidentifies fragments as ICMP or TCP
- Bidirectional filter generation uses `ip.addr` / `eth.addr` for correct two-way matching
- AI-Assisted: yes (Claude) — TCP stream statistics integration, theme-aware UI, installer improvements, documentation

## [0.3.1] - 2026-02-15

### Added
- **User Preferences Persistence** - Window size, position, splitter layout, display mode (IP/MAC), metric (Packets/Bytes), Top N, view (Circle/Table), and line thickness are saved to `~/.PacketCircle/settings.ini` and restored on next launch
- **Connection Popup** - Click a line in the circle to see a port-level connection summary with protocol, destination port, service name, and packet counts
- **Context Menu Filtering** - Right-click a row in the connection popup to apply a Wireshark display filter or follow a TCP stream
- **Search Blinking in Pair List** - Search results blink red/yellow in both the circle and the pair list simultaneously
- **Name Resolution** - Circle nodes and pair list display resolved names matching Wireshark's global name resolution settings
- **Modern Controls UI** - Redesigned toolbar with segmented button groups and icon-style action buttons
- **Responsive Layout** - Window scales from 640x480 to Full HD+; circle and node fonts resize proportionally
- **Version in Title Bar** - Plugin window title now shows the current version
- **Windows 10 Guidance** - Windows installer detects Windows 10 and provides targeted advice for common VC++ runtime and DLL loading issues

### Changed
- Minimum window size reduced to 640x480 for older displays
- Default window size set to 1280x780

### Fixed
- Search bar visibility on Windows (text was black on black background)
- Splitter handle now easier to grab on Windows
- AI-Assisted: yes (Claude) — UI development, preference persistence, connection popup, Windows compatibility, documentation

## [0.2.2] - 2026-02-13

### Added
- **Adaptive MAC Display** - MAC addresses in the pair list show abbreviated form when the panel is narrow and full address when the panel is wide enough
- **Multi-Version Linux Support** - Unified installer with pre-built binaries for Wireshark 4.2.x, 4.4.x, and 4.6.x
- **Smart Installer** - Linux installer auto-detects Wireshark version and installs the correct binary
- Source code uses conditional compilation to support Wireshark 4.2.x–4.6.x APIs
- AI-Assisted: yes (Claude) — build automation, installer scripting, cross-platform compatibility, documentation

### Changed
- Reduced font size on Windows for better cross-platform consistency

### Fixed
- Fixed protocol color mapping documentation to match actual implementation

## [0.2.1] - 2026-02-11

### Added
- **Universal Binary** - macOS plugin now runs natively on both Intel (x86_64) and Apple Silicon (arm64)
- **Linux x86_64 Binary** - Pre-built plugin for Linux (Ubuntu 24.04 / Debian-based)
- **Wireshark 4.6.x Compatibility** - Built against Wireshark 4.6.3 for broad 4.6.x support
- **PDF Report Export** - Generate a professional one-page PDF report with circle visualization, IP pair table, and summary
- **Clear Filter Button** - Quickly reset the Wireshark display filter and show all connections
- **Node Tooltips** - Hover over circle nodes to see destination ports, service names, and packet counts
- **Protocol Filtering** - Interactive checkboxes to filter the visualization by specific protocols
- **Mixed Protocol Visualization** - Dotted lines with alternating TCP/UDP colors for mixed-protocol connections
- **Search Filter** - Search box to quickly find IP addresses in the pair list
- **Directional Filtering** - Display filters now correctly match a single direction (A->B) instead of both directions
- **Resizable Splitter** - Drag the divider between the circle and pair list to resize panels
- **Help Dialog** - In-app help documenting all features and controls

### Changed
- Increased default window size to prevent button text clipping
- Circle visualization only shows selected pairs (non-selected pairs are completely hidden)
- PDF circle uses white background with high-contrast labels for print readability
- Improved control bar spacing and layout

### Fixed
- Fixed issue where selecting a single pair showed multiple lines on the circle
- Fixed bidirectional filter generation (was showing both A->B and B->A instead of just the selected direction)
- Fixed splitter between circle and pair list (was visible but non-functional)
- Fixed PDF table column widths to prevent "Bytes" label clipping
- Fixed installer script compatibility (POSIX printf, Wireshark version detection, plugin path discovery)
- Installer now checks Wireshark version and warns if not 4.6.x (prevents installing incompatible binary)

## [0.1.0] - 2025-12-01

### Initial Release
- Circle visualization of network communication pairs
- Protocol color coding (HTTP, HTTPS, SMB, DNS, MSSQL, SSH, FTP, TCP, UDP)
- Line weight proportional to traffic volume
- Top 10/25/50 conversation limits
- Packets and Bytes metric switching
- Circle and Table view modes
- MAC and IP address pair modes
- Wireshark display filter integration
- Select All / Select None bulk operations
- Protocol legend with color indicators
