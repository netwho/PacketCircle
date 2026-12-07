# Graph View — Scoring Algorithms

This document explains how PacketCircle computes the **TCP Quality** score, the **Expert Info**
severity and the **Anomaly Score** used to colour edges in the Graph view. TCP Quality and Expert
Info are also shown in the connection panel and the Score dialog in every view (Circle, Table, Graph).

> TCP Quality and Expert Info come from Wireshark's own TCP analysis and Expert Info, collected
> during PacketCircle's main analysis pass. The Anomaly Score is computed from aggregate statistics
> per communication pair (byte count, packet count, destination port table, protocol identity,
> frame timestamps).

---

## TCP Quality Score

*(v0.6.0 — replaces the earlier heuristic "TCP Health" score)*

**Range:** 0 (poor) … 100 (excellent), per connection, both directions
**Grades / colour map:** Green = Excellent 80+ · Yellow-green = Good 60–79 · Orange = Fair 40–59 · Red = Poor <40 · Grey = not TCP

The score starts at 100 and subtracts a penalty for each problem Wireshark's TCP analysis found:

| Problem | Penalty |
|--------|---------|
| Abrupt reset (RST that ends a running connection) | −40 |
| Endpoint retransmission rate | −2.5 per 1 % of segments, max −40 |
| Zero-window events | −4 each, max −25 |
| Slow handshake (SYN → SYN/ACK) | > 100 ms −5 · > 200 ms −15 · > 500 ms −30 |

### What is not penalised

- **Capture duplicates** — same SEQ *and* same IP ID: the packet was captured twice (SPAN/tap
  artefact), not resent by the endpoint.
- **Spurious retransmissions** and gap-filling segments that Wireshark labels "retransmission"
  are shown in the Score dialog but not penalised.
- **Web teardown** — an HTTP(S) server resetting the connection after sending its response.
- RST/SYN segments with window 0 are not counted as zero-window stalls.

Resets are classified as **refused**, **abrupt** or **web teardown**; unanswered SYNs and
unexpected FINs are counted and listed in the Score dialog.

---

## Expert Info

Wireshark Expert Info items (error / warning / note / chat) are collected per connection from the
packet tree. In **Expert Info** edge mode the edge takes the colour of the worst severity found:

**Red** = error · **Orange** = warning · **Yellow** = note · **Green** = none

Hovering an edge lists the most frequent messages. The Score dialog lists all of them by severity
and count, explains common ones, and has a link that applies a display filter for the connection's
expert packets.

---

## Anomaly Score

**Range:** 0% (clean) … 100% (highly anomalous)  
**Baseline:** 0%  
**Color map:** Green ≤12% · Yellow 13–30% · Orange 31–55% · Red >55%

The score starts at 0% and increases for each detected signal.

### Port diversity (port scan indicators)

| Signal | Condition | Change |
|--------|-----------|--------|
| Critical diversity | Destination ports > **20** | +50% |
| High diversity | Destination ports > **10** | +35% |
| Elevated diversity | Destination ports > **5** | +20% |
| Slight diversity | Destination ports > **2** | +8% |

### Scan rate

| Signal | Condition | Change |
|--------|-----------|--------|
| Rapid scan | Ports > **3** and avg packets/port < **3.0** | +20% |

### Flood patterns

| Signal | Condition | Change |
|--------|-----------|--------|
| SYN flood | Avg packet size < **60 B** and packet count > **15** | +25% |
| Small-packet flood | Avg packet size < **100 B** and packet count > **30** | +10% |

### Raw TCP signals

| Signal | Condition | Change |
|--------|-----------|--------|
| Raw TCP multi-port | Protocol = "TCP" and destination ports > 1 | +15% |
| Raw TCP tiny packets | Protocol = "TCP" and avg packet size < 100 B | +10% |

### Legacy / insecure destination ports (fixed, not configurable)

| Port | Service | Change |
|------|---------|--------|
| 23 | Telnet — plaintext remote shell | +20% |
| 513 | rlogin — legacy insecure login | +15% |
| 514 | rsh — legacy insecure shell | +15% |
| 69 | TFTP — unauthenticated file transfer | +10% |

### Exfiltration indicator

| Signal | Condition | Change |
|--------|-----------|--------|
| One-way high-volume | No reverse direction and packet count > **100** | +15% |

### Notes

- When both directions of a pair are available, the **higher** (worse) anomaly score is used.
- Thresholds marked in **bold** are the defaults and can be adjusted in
  Settings → Graph Thresholds.

---

---

## TCP Window Mode

**Color map:** Green = healthy · Yellow = mild pressure · Orange = constrained · Red = zero-window stall

Colors edges by receiver-side TCP window pressure observed during the connection:

| Color | Condition |
|-------|-----------|
| Green | No zero-window events and average window > 64 KB |
| Yellow | Average window between 8 KB and 64 KB (mild back-pressure) |
| Orange | Average window below 8 KB (constrained — receiver buffer almost full) |
| Red | One or more zero-window events detected (full stall) |

Zero-window events and window sizes are extracted from `tcp.window_size_value` in the dissection tree. Only TCP connections are colored; non-TCP pairs remain grey.

---

## High Risk Mode

**Color map:** Grey = safe · Yellow = elevated · Orange = high · Red = critical · Violet = VPN/TOR

Colors edges by the highest-risk port observed on the connection. Risk levels are fixed and not configurable:

| Color | Risk Level | Ports / Protocols |
|-------|-----------|-------------------|
| Red — Critical | Cleartext shell or file transfer, trivially exploitable | Telnet (23), FTP/FTP-Data (21/20), rsh/rexec/rlogin (512–514), TFTP (69), native X11 (6000–6063), VNC (5900–5902) |
| Orange — High | Remote management with known CVE exposure | RDP (3389), WinRM (5985/5986), AnyDesk (7070) |
| Yellow — Elevated | Encrypted but sensitive or historically targeted | SSH (22), MQTT unencrypted (1883), SNMP (161/162) |
| Violet — VPN/TOR | Tunneling or anonymization infrastructure | OpenVPN (1194), WireGuard (51820), L2TP (1701), IKE/IPsec (500/4500), TOR (9001/9030/9050/9150) |
| Grey — Normal | All other traffic | — |

Hovering an edge in High Risk mode shows a tooltip listing each detected risk signal by name.

---

## Score Breakdown in the UI

Click any connection — an arc in the Circle view, a row in the Table view or an edge in the
Graph view — to open the connection panel. Its **Score** button opens the Score dialog with:

- the TCP Quality score, every penalty that applied and how it is calculated;
- the TCP analysis counters (Wireshark-flagged vs. endpoint retransmissions, capture duplicates,
  lost segments, duplicate ACKs, resets by type, unanswered SYNs);
- the Wireshark Expert Info found on the connection, with a filter button for those packets;
- the Anomaly Score breakdown: every signal that fired and its contribution.

For TCP connections the breakdown also shows **TCP Window statistics**: minimum, maximum,
and average receiver window size (bytes), the number of zero-window events observed,
and the maximum zero-window stall duration (ms). These values are the same ones used to
color the edge in **TCP Window** mode and help diagnose receiver-side bottlenecks alongside
the TCP Quality score.

---

## Threshold Groups

Default thresholds are designed for typical enterprise/datacenter traffic.
You can create custom groups in **Settings → Graph Thresholds** to tune sensitivity
for different environments:

- **Strict (production)** — lower port diversity thresholds, smaller packet size bins
- **Relaxed (lab/dev)** — higher flood packet counts, more ports tolerated
- **IoT / embedded** — smaller packet sizes expected, fewer ports normal

Select the active group from the Settings drop-down. The graph recomputes scores
and re-colors edges immediately.
