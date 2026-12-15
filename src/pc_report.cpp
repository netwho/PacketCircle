/*
 * PacketCircle - PDF report (modelled on the PacketCircle Native reports)
 *
 * Copyright (C) 2026 Walter Hofstetter
 * https://github.com/netwho/PacketCircle
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Three report types (Summary, Detailed, Field guide) drawn with QPainter on
 * a QPdfWriter, portrait A4 or US Legal. All numbers come from the
 * PacketCircle analysis of the Wireshark dissection: conversations (both
 * directions merged), TCP Quality score, ACK RTT, Wireshark Expert Info and
 * the destination ports / protocols of each pair.
 *
 * The report is drawn twice: the first pass (into a buffer) learns the page
 * of every section, the second draws the contents list and "Page N of M".
 * Coordinates are PDF points (1/72 in): the painter is scaled from the
 * writer's resolution.
 */

#include "pc_report.h"
#include "ui_bridge.h"

#include <QDate>
#include <QPdfWriter>
#include <QPainter>
#include <QBuffer>
#include <QFile>
#include <QFileInfo>
#include <QCryptographicHash>
#include <QDateTime>
#include <QLocale>
#include <QHash>
#include <QMap>
#include <QFontMetricsF>
#include <QFontDatabase>
#include <QPageSize>
#include <QPageLayout>
#include <QPixmap>

#include <algorithm>
#include <cmath>
#include <climits>
#include <cstring>

namespace {

/* ── Palette (same as the native report) ──────────────────────────────── */
const QColor INK(0x1D, 0x21, 0x27);
const QColor MUTED(0x6B, 0x72, 0x80);
const QColor RULE(0xD9, 0xDD, 0xE3);
const QColor PANEL(0xF3, 0xF5, 0xF8);
const QColor ZEBRA(0xFA, 0xFB, 0xFC);
const QColor TEAL(0x1F, 0x8F, 0x86);
const QColor AMBER(0xE6, 0x9E, 0x1F);
const QColor BLUE(0x3B, 0x82, 0xF6);
const QColor RED(0xDC, 0x28, 0x28);
const QColor GREY(0x80, 0x80, 0x80);

const double MARGIN = 46.0;
const int    RES    = 72;                /* writer dpi: 1 device unit = 1 point */

/* ── Formatting ───────────────────────────────────────────────────────── */
QString grouped(quint64 n) { return QLocale(QLocale::English).toString((qulonglong)n); }

QString byteText(quint64 b)
{
    const char *u[] = {"B", "kB", "MB", "GB", "TB"};
    double v = (double)b; int i = 0;
    while (v >= 1000.0 && i < 4) { v /= 1000.0; i++; }
    if (i == 0) return QString("%1 B").arg(b);
    return QString("%1 %2").arg(v, 0, 'f', v < 10 ? 2 : (v < 100 ? 1 : 0)).arg(u[i]);
}

QString msText(double ms)
{
    if (ms < 0) return QStringLiteral("-");
    if (ms < 10) return QString("%1 ms").arg(ms, 0, 'f', 2);
    if (ms < 1000) return QString("%1 ms").arg(ms, 0, 'f', 1);
    return QString("%1 s").arg(ms / 1000.0, 0, 'f', 2);
}

QString durationText(double s)
{
    if (s <= 0) return QStringLiteral("-");
    if (s < 60) return QString("%1 s").arg(s, 0, 'f', 3);
    qint64 t = (qint64)std::llround(s);
    qint64 h = t / 3600, m = (t % 3600) / 60, sec = t % 60;
    if (h > 0) return QString("%1 h %2 min %3 s").arg(h).arg(m, 2, 10, QChar('0')).arg(sec, 2, 10, QChar('0'));
    return QString("%1 min %2 s").arg(m).arg(sec, 2, 10, QChar('0'));
}

QString timeText(double ts)
{
    if (ts <= 0) return QStringLiteral("-");
    return QDateTime::fromMSecsSinceEpoch((qint64)std::llround(ts * 1000.0))
        .toString("yyyy-MM-dd HH:mm:ss.zzz");
}

QColor gradeColor(const pc_tcp_quality_t &q)
{
    if (!q.valid) return GREY;
    if (q.score >= PC_TCPQ_EXCELLENT_MIN) return QColor(0, 200, 80);
    if (q.score >= PC_TCPQ_GOOD_MIN)      return QColor(160, 220, 0);
    if (q.score >= PC_TCPQ_FAIR_MIN)      return QColor(255, 165, 0);
    return QColor(220, 40, 40);
}

QColor sevColor(int sev)
{
    switch (sev) {
    case PC_EXPERT_SEV_ERROR: return RED;
    case PC_EXPERT_SEV_WARN:  return AMBER;
    case PC_EXPERT_SEV_NOTE:  return BLUE;
    default:                  return MUTED;
    }
}

QColor protoColor(const QString &name)
{
    guint32 rgb = packet_analyzer_get_protocol_color(name.toUtf8().constData());
    QColor c((rgb >> 16) & 0xFF, (rgb >> 8) & 0xFF, rgb & 0xFF);
    return c.darker(125);   /* the circle palette is pastel; darken for paper */
}

QString sevName(int sev) { return QString::fromUtf8(packet_analyzer_expert_sev_name(sev)); }

/* ── Report data ──────────────────────────────────────────────────────── */

struct Edge {
    const comm_pair_t *a = nullptr, *b = nullptr;
    QString hostA, hostB, proto;
    quint64 packets = 0, bytes = 0;
    double  firstTs = 0, lastTs = 0;
    pc_tcp_quality_t q;
    double  ackRtt = -1;         /* average ACK RTT (ms), both directions */
    guint32 syn = 0, fin = 0, rst = 0;
    guint32 winMin = UINT_MAX;
    gint    expertMaxSev = -1;
    QString label() const { return hostA + QString::fromUtf8(" ↔ ") + hostB; }
};

struct Host  { QString label; quint64 packets = 0, bytes = 0; int convs = 0; };
struct Port  { unsigned port = 0; quint64 packets = 0; bool tcp = false, udp = false; int convs = 0; QString service; };
struct Proto { QString name; quint64 bytes = 0, packets = 0; int convs = 0; };
struct ExpertType {
    QString key, summary; int sev = 0; guint32 group = 0;
    quint64 count = 0; int convs = 0; QString example;
};
struct ExpertFinding { int edge; int sev; QString summary; quint64 count; };

struct Data {
    QString fileName, filePath, fileType, encap, dfilter, sha256, mode;
    qint64  fileSize = -1;
    unsigned frames = 0;
    double  firstTs = 0, lastTs = 0;
    quint64 packets = 0, bytes = 0;

    QVector<Edge>  edges;      /* busiest first (packets) */
    QVector<Host>  hosts;      /* busiest first (packets) */
    QVector<Port>  ports;      /* busiest first */
    QVector<Proto> protoBytes; /* per-packet highest protocol, by bytes */
    QVector<Proto> protoConvs; /* main protocol of each conversation    */
    int tcpPorts = 0, udpPorts = 0;

    /* TCP */
    int     tcpConvs = 0;
    int     grades[4] = {0, 0, 0, 0};          /* Excellent, Good, Fair, Poor */
    pc_tcp_quality_t tcpSum;                   /* counters summed over all TCP conversations */
    guint32 syn = 0, fin = 0;
    double  rttMedian = -1, rttP95 = -1, rttMax = -1, hsMedian = -1;
    int     winBuckets[5] = {0, 0, 0, 0, 0};    /* zero, <4k, 4-32k, 32-64k, >=64k */
    QVector<int> problems;                     /* edge indices, worst first */
    QVector<int> busyTcp;                      /* edge indices, most bytes first */
    QStringList scoreRules;                    /* "Abrupt reset (RST): -… " */

    /* Expert */
    quint64 sevTotals[PC_EXPERT_SEV_COUNT] = {0, 0, 0, 0, 0};
    QVector<ExpertType>    expertTypes;        /* severity, then count */
    QVector<ExpertFinding> findings;           /* warnings / errors per conversation */
};

QString hostLabel(const char *resolved, const char *raw)
{
    if (resolved && *resolved) return QString::fromUtf8(resolved);
    return QString::fromUtf8(raw ? raw : "?");
}

double percentile(QVector<double> v, double p)
{
    if (v.isEmpty()) return -1;
    std::sort(v.begin(), v.end());
    if (p == 0.5) {
        int n = (int)v.size();
        return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0;
    }
    int i = (int)std::ceil(p * v.size()) - 1;
    return v[std::clamp(i, 0, (int)v.size() - 1)];
}

void buildData(Data &d, const analysis_result_t *res)
{
    /* Capture file facts */
    const char *fn = circle_vis_get_capture_filename();
    if (fn) { d.filePath = QString::fromUtf8(fn); g_free((gpointer)fn); }
    d.fileName = d.filePath.isEmpty() ? QStringLiteral("(unsaved capture)") : QFileInfo(d.filePath).fileName();
    if (!d.filePath.isEmpty()) {
        QFileInfo fi(d.filePath);
        if (fi.exists()) {
            d.fileSize = fi.size();
            if (d.fileSize <= (qint64)2 * 1024 * 1024 * 1024) {
                QFile f(d.filePath);
                if (f.open(QIODevice::ReadOnly)) {
                    QCryptographicHash h(QCryptographicHash::Sha256);
                    if (h.addData(&f)) d.sha256 = QString::fromLatin1(h.result().toHex());
                }
            } else {
                d.sha256 = QStringLiteral("not computed (file larger than 2 GB)");
            }
        }
    }
    pc_capture_info_t ci;
    if (circle_vis_get_capture_info(&ci)) {
        d.encap   = QString::fromUtf8(ci.encapsulation ? ci.encapsulation : "");
        d.fileType = QString::fromUtf8(ci.file_type ? ci.file_type : "");
        d.dfilter = QString::fromUtf8(ci.display_filter ? ci.display_filter : "");
        d.frames  = ci.frame_count;
        d.firstTs = ci.first_ts;
        d.lastTs  = ci.last_ts;
        circle_vis_free_capture_info(&ci);
    }
    if (res && res->encap_name) d.encap = QString::fromUtf8(res->encap_name) +
                                          (d.encap.isEmpty() ? QString() : " (" + d.encap + ")");
    if (!res) return;
    d.packets = res->total_packets;
    d.bytes   = res->total_bytes;
    d.mode = res->mode == ANALYSIS_MODE_L2_MAC ? QStringLiteral("MAC (layer 2)")
           : res->mode == ANALYSIS_MODE_WIFI   ? QStringLiteral("Wi-Fi monitor")
                                               : QStringLiteral("IP (layer 3)");

    /* Conversations: merge both directions */
    QHash<QString, int> edgeIdx;
    for (GList *l = res->pairs; l; l = l->next) {
        const comm_pair_t *p = (const comm_pair_t *)l->data;
        if (!p || !p->src_addr || !p->dst_addr) continue;
        QString s = QString::fromUtf8(p->src_addr), t = QString::fromUtf8(p->dst_addr);
        QString key = s < t ? s + '|' + t : t + '|' + s;
        auto it = edgeIdx.find(key);
        if (it == edgeIdx.end()) {
            Edge e; e.a = p;
            e.hostA = hostLabel(p->resolved_src, p->src_addr);
            e.hostB = hostLabel(p->resolved_dst, p->dst_addr);
            edgeIdx.insert(key, (int)d.edges.size());
            d.edges.append(e);
        } else if (!d.edges[*it].b) {
            d.edges[*it].b = p;
        }
    }

    QHash<QString, int> hostIdx;
    QMap<unsigned, Port> ports;
    QHash<QString, Proto> protoConv;
    QVector<double> rtts, hs;
    memset(&d.tcpSum, 0, sizeof d.tcpSum);

    for (Edge &e : d.edges) {
        const comm_pair_t *dirs[2] = {e.a, e.b};
        quint64 bestPk = 0;
        for (const comm_pair_t *p : dirs) {
            if (!p) continue;
            e.packets += p->packet_count;
            e.bytes   += p->byte_count;
            if (p->packet_count >= bestPk && p->top_protocol) {
                bestPk = p->packet_count; e.proto = QString::fromUtf8(p->top_protocol);
            }
            if (p->first_ts > 0 && (e.firstTs == 0 || p->first_ts < e.firstTs)) e.firstTs = p->first_ts;
            if (p->last_ts > e.lastTs) e.lastTs = p->last_ts;
            e.syn += p->tcpq_syn + p->tcpq_synack;
            e.fin += p->tcpq_fin;
            e.rst += p->tcpq_rst;
            if (p->tcp_win_count > 0 && p->tcp_win_min < e.winMin) e.winMin = p->tcp_win_min;
            if (p->expert_max_sev > e.expertMaxSev) e.expertMaxSev = p->expert_max_sev;
            for (int s = 0; s < PC_EXPERT_SEV_COUNT; s++) d.sevTotals[s] += p->expert_count[s];
        }
        if (e.proto.isEmpty()) e.proto = QStringLiteral("Unknown");
        double rsum = 0; guint32 rcnt = 0;
        for (const comm_pair_t *p : dirs)
            if (p && p->tcpq_ack_rtt_count) { rsum += p->tcpq_ack_rtt_sum_ms; rcnt += p->tcpq_ack_rtt_count; }
        if (rcnt) e.ackRtt = rsum / rcnt;
        packet_analyzer_tcp_quality(e.a, e.b, &e.q);

        /* hosts */
        const QString hk[2] = {QString::fromUtf8(e.a->src_addr), QString::fromUtf8(e.a->dst_addr)};
        const QString hl[2] = {e.hostA, e.hostB};
        for (int i = 0; i < 2; i++) {
            auto it = hostIdx.find(hk[i]);
            if (it == hostIdx.end()) {
                Host h; h.label = hl[i];
                it = hostIdx.insert(hk[i], (int)d.hosts.size());
                d.hosts.append(h);
            }
            Host &h = d.hosts[*it];
            h.packets += e.packets; h.bytes += e.bytes; h.convs++;
        }

        /* ports */
        for (const comm_pair_t *p : dirs) {
            if (!p || !p->dst_ports) continue;
            GHashTableIter pit; gpointer k, v;
            g_hash_table_iter_init(&pit, p->dst_ports);
            while (g_hash_table_iter_next(&pit, &k, &v)) {
                unsigned port = GPOINTER_TO_UINT(k);
                const port_stats_t *ps = (const port_stats_t *)v;
                Port &pt = ports[port];
                pt.port = port;
                pt.packets += ps->count;
                pt.tcp = pt.tcp || ps->is_tcp;
                pt.udp = pt.udp || ps->is_udp;
                pt.convs++;
            }
        }

        /* main protocol of the conversation */
        Proto &pc = protoConv[e.proto];
        pc.name = e.proto; pc.convs++; pc.packets += e.packets; pc.bytes += e.bytes;

        /* TCP */
        if (e.q.valid) {
            d.tcpConvs++;
            int g = e.q.score >= PC_TCPQ_EXCELLENT_MIN ? 0 : e.q.score >= PC_TCPQ_GOOD_MIN ? 1
                  : e.q.score >= PC_TCPQ_FAIR_MIN ? 2 : 3;
            d.grades[g]++;
            pc_tcp_quality_t &s = d.tcpSum;
            s.packets += e.q.packets; s.retrans += e.q.retrans; s.ws_retrans += e.q.ws_retrans;
            s.fast_retrans += e.q.fast_retrans; s.spurious += e.q.spurious; s.capture_dup += e.q.capture_dup;
            s.zero_window += e.q.zero_window; s.rst += e.q.rst; s.rst_abort += e.q.rst_abort;
            s.rst_refused += e.q.rst_refused; s.rst_teardown += e.q.rst_teardown;
            s.syn_unanswered += e.q.syn_unanswered; s.fin_unexpected += e.q.fin_unexpected;
            s.lost_segment += e.q.lost_segment; s.ack_lost += e.q.ack_lost; s.dup_ack += e.q.dup_ack;
            s.out_of_order += e.q.out_of_order; s.window_full += e.q.window_full; s.keep_alive += e.q.keep_alive;
            d.syn += e.syn; d.fin += e.fin;
            if (e.ackRtt >= 0) rtts.append(e.ackRtt);
            if (e.q.hs_rtt_ms >= 0) hs.append(e.q.hs_rtt_ms);
            if (e.winMin != UINT_MAX) {
                int b = e.winMin == 0 ? 0 : e.winMin < 4096 ? 1 : e.winMin < 32768 ? 2 : e.winMin < 65536 ? 3 : 4;
                d.winBuckets[b]++;
            }
            if (d.scoreRules.isEmpty())
                for (int i = 0; i < e.q.n_lines; i++)
                    d.scoreRules << QString("%1: %2").arg(QString::fromUtf8(e.q.lines[i].label),
                                                          QString::fromUtf8(e.q.lines[i].rule));
        }
    }

    auto byPackets = [](const auto &x, const auto &y) { return x.packets > y.packets; };
    std::stable_sort(d.edges.begin(), d.edges.end(), byPackets);
    std::stable_sort(d.hosts.begin(), d.hosts.end(), byPackets);
    for (Port &p : ports) {
        if (p.tcp) d.tcpPorts++;
        if (p.udp) d.udpPorts++;
        const char *svc = circle_vis_port_service(p.udp && !p.tcp, p.port);
        if (svc) p.service = QString::fromUtf8(svc);
        d.ports.append(p);
    }
    std::stable_sort(d.ports.begin(), d.ports.end(), byPackets);
    for (const Proto &p : protoConv) d.protoConvs.append(p);
    std::stable_sort(d.protoConvs.begin(), d.protoConvs.end(), byPackets);
    if (res->protocols) {
        GHashTableIter it; gpointer k, v;
        g_hash_table_iter_init(&it, res->protocols);
        while (g_hash_table_iter_next(&it, &k, &v)) {
            const protocol_stats_t *ps = (const protocol_stats_t *)v;
            if (!ps->protocol_name || ps->count == 0) continue;
            Proto p; p.name = QString::fromUtf8(ps->protocol_name); p.bytes = ps->count;
            d.protoBytes.append(p);
        }
        std::sort(d.protoBytes.begin(), d.protoBytes.end(),
                  [](const Proto &x, const Proto &y) { return x.bytes > y.bytes; });
    }

    d.rttMedian = percentile(rtts, 0.5);
    d.rttP95    = percentile(rtts, 0.95);
    d.rttMax    = rtts.isEmpty() ? -1 : *std::max_element(rtts.begin(), rtts.end());
    d.hsMedian  = percentile(hs, 0.5);

    /* TCP lists (indices into the sorted edges) */
    for (int i = 0; i < d.edges.size(); i++) {
        const Edge &e = d.edges[i];
        if (!e.q.valid) continue;
        d.busyTcp.append(i);
        if (e.q.score < PC_TCPQ_EXCELLENT_MIN || e.q.rst_abort || e.q.zero_window)
            d.problems.append(i);
    }
    std::stable_sort(d.busyTcp.begin(), d.busyTcp.end(),
                     [&](int x, int y) { return d.edges[x].bytes > d.edges[y].bytes; });
    std::stable_sort(d.problems.begin(), d.problems.end(), [&](int x, int y) {
        const Edge &a = d.edges[x], &b = d.edges[y];
        if (a.q.score != b.q.score) return a.q.score < b.q.score;
        return a.q.retrans > b.q.retrans;
    });

    /* Expert info: types over the capture, findings per conversation */
    QHash<QString, int> typeIdx;
    for (int i = 0; i < d.edges.size(); i++) {
        const Edge &e = d.edges[i];
        GList *list = packet_analyzer_expert_list(e.a, e.b);
        for (GList *l = list; l; l = l->next) {
            const pc_expert_type_t *t = (const pc_expert_type_t *)l->data;
            QString key = QString::fromUtf8(t->key ? t->key : "");
            auto it = typeIdx.find(key);
            if (it == typeIdx.end()) {
                ExpertType x;
                x.key = key; x.summary = QString::fromUtf8(t->summary ? t->summary : t->key);
                x.sev = t->sev; x.group = t->group; x.example = e.label();
                it = typeIdx.insert(key, (int)d.expertTypes.size());
                d.expertTypes.append(x);
            }
            ExpertType &x = d.expertTypes[*it];
            x.count += t->count; x.convs++;
            if (t->sev >= PC_EXPERT_SEV_WARN)
                d.findings.append({i, t->sev, QString::fromUtf8(t->summary ? t->summary : t->key), t->count});
        }
        packet_analyzer_free_expert_list(list);
    }
    std::stable_sort(d.expertTypes.begin(), d.expertTypes.end(), [](const ExpertType &x, const ExpertType &y) {
        if (x.sev != y.sev) return x.sev > y.sev;
        return x.count > y.count;
    });
    std::stable_sort(d.findings.begin(), d.findings.end(), [](const ExpertFinding &x, const ExpertFinding &y) {
        if (x.sev != y.sev) return x.sev > y.sev;
        return x.count > y.count;
    });
}

/* ── Section texts ────────────────────────────────────────────────────── */

struct Note { const char *source, *data, *howto; };

Note sectionNote(int s)
{
    switch (s) {
    case PCR_FILE: return {
        "The capture file open in Wireshark and the PacketCircle analysis of its dissection.",
        "File size, SHA-256, format, link type, time span, frame and byte totals, conversations, hosts, ports and Expert totals.",
        "Confirm that you analysed the intended file: compare the hash and time span with your case notes. If a display filter is shown, only the packets it matched were counted." };
    case PCR_CIRCLE: return {
        "The PacketCircle circle view as it was on screen when the report was made.",
        "Hosts on a circle, one line per conversation, coloured by its main protocol; line width follows the traffic when enabled.",
        "Hosts with many lines are servers, gateways or scanners. A single thick line is a large transfer. Colours you do not expect on a segment deserve a closer look in Wireshark." };
    case PCR_HOSTS: return {
        "PacketCircle conversations, added up per host (each conversation counts for both of its hosts).",
        "Packets and bytes per host, busiest ten.",
        "Tall bars are the dominant hosts. An unexpected address at the top may be a scanner, a backup or an exfiltration endpoint worth prioritising." };
    case PCR_PAIRS: return {
        "PacketCircle conversations with both directions merged (A ↔ B). Grade from the PacketCircle TCP Quality score.",
        "Packets and bytes in both directions, main protocol, TCP Quality score and grade.",
        "Start with the biggest conversations and any Fair or Poor grade: those carry retransmissions, abrupt resets, zero windows or slow handshakes." };
    case PCR_PORTS: return {
        "Destination ports of the TCP and UDP packets of each conversation; service names from Wireshark's services file.",
        "Packets and conversations per destination port, busiest first.",
        "Cleartext services (telnet, ftp, http) on production networks deserve scrutiny. High port numbers with few conversations are often clients or dynamic ports, not services." };
    case PCR_PROTOCOLS: return {
        "The highest protocol Wireshark decoded in each packet, and the main protocol of each conversation.",
        "Bytes per protocol and share of all analysed bytes; conversations, packets and bytes per main protocol.",
        "This is what the traffic carried, not how it was framed: each packet counts once, under its deepest decoded protocol." };
    case PCR_TCP: return {
        "Wireshark's TCP analysis (tcp.analysis.*), ACK RTT samples and the PacketCircle TCP Quality score.",
        "Capture-wide TCP counters, ACK and handshake RTT, grade distribution, receive windows, conversations to look at first and the busiest TCP conversations.",
        "Endpoint retransmissions mean loss or delay on the path; capture duplicates and 'previous segment not captured' are usually the capture itself (SPAN, drops). Zero windows mean a receiver that cannot keep up." };
    case PCR_EXPERT: return {
        "Wireshark Expert Info read from the protocol tree of every packet, per conversation.",
        "Totals per severity, one card per finding type (what it means, when it is often harmless) and the warnings and errors per conversation.",
        "Work from errors to warnings. Many findings are normal at the start of a capture or with SPAN ports; the notes on each card say when." };
    case PCR_CRYPTO: return {
        "The TLS handshakes in the capture (suite, key-exchange group, server certificate, signature) and the SSH negotiation (identification strings and both KEXINIT messages).",
        "A strength rating per TLS and SSH session (Excellent, Good, Weak, Suspicious) with a legend and the reason for every rating below Excellent; then, for TLS, the key-exchange group, certificate key, signature and the P-256 flag.",
        "The rating is how hard the negotiated encryption would be to break: the weakest of version, cipher, key exchange, certificate key and signature that is visible. It does not judge the software, unseen key sizes or algorithms that were only offered. In TLS 1.3 the certificate is encrypted and therefore not rated. SSH sessions appear only when the start of the connection was captured." };
    case PCR_GLOSSARY: return {
        "PacketCircle report vocabulary.",
        "Plain-language definitions with the page of the section that uses each term.",
        "Read this last, or jump here from a metric you do not recognise." };
    default: return {
        "The report data at generation time.",
        "Key totals from the capture, TCP and Expert sections.",
        "Look for outliers: one host dominating, many Poor grades, abrupt resets, cleartext services on sensitive segments." };
    }
}

/* ── Layout ───────────────────────────────────────────────────────────── */

struct Plan {
    int total = 0;
    QVector<QPair<QString, int>> sections;   /* contents: title, first page */
};

enum FontKind { SANS, BOLD, MONO };

struct Column { QString title; double width; bool right; };
struct Cell {
    QString text;
    QColor  color = INK;
    QColor  dot;           /* invalid = no dot */
};
Cell c(const QString &s) { return Cell{s, INK, QColor()}; }
Cell dot(const QString &s, const QColor &col) { return Cell{s, INK, col}; }

struct Bar { QString label, value; double frac; QColor color; };

class Renderer {
public:
    Renderer(QPdfWriter *w, const Data &d, const PcReportOptions &o, const Plan &plan)
        : m_w(w), d(d), o(o), m_plan(plan)
    {
        m_k = m_w->resolution() / 72.0;
        m_W = m_w->width() / m_k;
        m_H = m_w->height() / m_k;
        m_sans = QStringLiteral("Helvetica");
        m_mono = QFontDatabase::systemFont(QFontDatabase::FixedFont).family();
    }

    bool run();
    Plan seen;

private:
    QPdfWriter *m_w;
    QPainter p;
    const Data &d;
    const PcReportOptions &o;
    Plan m_plan;
    double m_k, m_W, m_H, y = 0;
    int pages = 0;
    QString heading, m_sans, m_mono;

    bool on(int s) const { return o.include[s] && pc_report_section_in_kind(s, o.kind); }
    double width() const { return m_W - 2 * MARGIN; }
    double bottom() const { return m_H - 52.0; }

    QFont font(double size, FontKind k) const
    {
        QFont f(k == MONO ? m_mono : m_sans);
        f.setStyleHint(k == MONO ? QFont::TypeWriter : QFont::SansSerif);
        f.setPointSizeF(size / m_k);          /* logical units = points after scaling */
        f.setBold(k == BOLD);
        return f;
    }
    double textW(const QString &s, double size, FontKind k) const
    {
        return QFontMetricsF(font(size, k), m_w).horizontalAdvance(s);
    }
    QString fit(const QString &s, double size, FontKind k, double maxW) const
    {
        return QFontMetricsF(font(size, k), m_w).elidedText(s, Qt::ElideRight, maxW);
    }
    QStringList wrap(const QString &s, double size, FontKind k, double maxW) const
    {
        QFontMetricsF fm(font(size, k), m_w);
        QStringList out;
        for (const QString &para : s.split('\n')) {
            QString line;
            for (const QString &word : para.split(' ', Qt::SkipEmptyParts)) {
                QString t = line.isEmpty() ? word : line + ' ' + word;
                if (fm.horizontalAdvance(t) <= maxW || line.isEmpty()) {
                    line = t;
                    /* a single word wider than the line (hashes, paths): break it */
                    while (fm.horizontalAdvance(line) > maxW && line.size() > 1) {
                        int n = (int)line.size();
                        while (n > 1 && fm.horizontalAdvance(line.left(n)) > maxW) n--;
                        out << line.left(n);
                        line = line.mid(n);
                    }
                } else {
                    out << line;
                    line = word;
                }
            }
            out << line;
        }
        return out;
    }
    void text(double x, double base, const QString &s, double size, FontKind k, const QColor &col)
    {
        p.setFont(font(size, k));
        p.setPen(col);
        p.drawText(QPointF(x, base), s);
    }
    void textRight(double x, double base, const QString &s, double size, FontKind k, const QColor &col)
    {
        text(x - textW(s, size, k), base, s, size, k, col);
    }
    void rect(double x, double yy, double w, double h, double r, const QColor &fill, const QColor &stroke = QColor())
    {
        p.setPen(stroke.isValid() ? QPen(stroke, 0.6) : QPen(Qt::NoPen));
        p.setBrush(fill.isValid() ? QBrush(fill) : QBrush(Qt::NoBrush));
        if (r > 0) p.drawRoundedRect(QRectF(x, yy, w, h), r, r);
        else       p.drawRect(QRectF(x, yy, w, h));
    }
    void line(double x1, double y1, double x2, double y2, double wd, const QColor &col)
    {
        p.setPen(QPen(col, wd));
        p.drawLine(QPointF(x1, y1), QPointF(x2, y2));
    }
    void circle(double cx, double cy, double r, const QColor &fill)
    {
        p.setPen(Qt::NoPen);
        p.setBrush(fill);
        p.drawEllipse(QPointF(cx, cy), r, r);
    }

    void newPage();
    void startPage();
    void ensure(double h) { if (y + h > bottom()) newPage(); }
    void gap(double h) { y += h; }
    void section(int s, const QString &title = QString());
    void note(int s);
    void h2(const QString &t);
    void para(const QString &t, double size, const QColor &col);
    void facts(const QVector<QPair<QString, QString>> &rows);
    void table(const QVector<Column> &cols, const QVector<QVector<Cell>> &rows);
    void bars(const QVector<Bar> &rows, double lw = 150, double vw = 110);
    void cards(const QVector<QPair<QString, QString>> &items, int perRow);
    void legend(const QList<QPair<QString, QColor>> &items);

    QStringList contents() const;
    int pageOf(const QString &title) const;

    void cover();
    void fileSummary(bool compact);
    void circlePage();
    void topHosts(int limit, bool bytesToo);
    void pairs(int limit);
    int  rowsFit() const;
    void portsSec();
    void protocols(int limit, bool table);
    void qualityBasis();
    void tcpCards(bool full);
    void problemTable(int limit, bool withWindow);
    void tcp();
    void expertTypeTable(int limit);
    void expert();
    void crypto();
    void strength();
    void glossary();
    void closing();
    void summaryReport();
    void fullReport();
};

void Renderer::startPage()
{
    if (pages > 0) m_w->newPage();
    pages++;
    p.resetTransform();
    p.scale(m_k, m_k);
}

void Renderer::newPage()
{
    startPage();
    text(MARGIN, 34, "PacketCircle", 9, BOLD, TEAL);
    textRight(m_W - MARGIN, 34, fit(d.fileName, 9, SANS, m_W * 0.5), 9, SANS, MUTED);
    line(MARGIN, 42, m_W - MARGIN, 42, 0.6, RULE);
    line(MARGIN, m_H - 40, m_W - MARGIN, m_H - 40, 0.6, RULE);
    text(MARGIN, m_H - 26, heading, 8.5, SANS, MUTED);
    QString lbl = m_plan.total > 0 ? QString("Page %1 of %2").arg(pages).arg(m_plan.total)
                                   : QString("Page %1").arg(pages);
    textRight(m_W - MARGIN, m_H - 26, lbl, 8.5, SANS, MUTED);
    y = 70;
}

void Renderer::section(int s, const QString &title)
{
    QString t = title.isEmpty() ? QString::fromUtf8(pc_report_section_title(s)) : title;
    heading = t;
    newPage();
    seen.sections.append({t, pages});
    text(MARGIN, y + 14, t, 20, BOLD, INK);
    y += 30;
    if (o.kind == PC_REPORT_FIELD_GUIDE) note(s);
}

void Renderer::note(int s)
{
    Note n = sectionNote(s);
    double w = width() - 24;
    QVector<QPair<QString, QStringList>> parts = {
        {"SOURCE", wrap(QString::fromUtf8(n.source), 8.8, SANS, w)},
        {"DATA", wrap(QString::fromUtf8(n.data), 8.8, SANS, w)},
        {"HOW TO READ", wrap(QString::fromUtf8(n.howto), 8.8, SANS, w)},
    };
    double h = 14;
    for (auto &pt : parts) h += 12 + pt.second.size() * 11 + 4;
    ensure(h + 6);
    rect(MARGIN, y, width(), h, 6, PANEL, RULE);
    rect(MARGIN, y, 3, h, 0, TEAL);
    double yy = y + 14;
    for (auto &pt : parts) {
        text(MARGIN + 12, yy, pt.first, 7.5, BOLD, TEAL);
        yy += 11;
        for (const QString &l : pt.second) { text(MARGIN + 12, yy, l, 8.8, SANS, INK); yy += 11; }
        yy += 4;
    }
    y += h + 12;
}

void Renderer::h2(const QString &t)
{
    ensure(34 + 18 + 32);
    gap(6);
    text(MARGIN, y + 12, t, 12.5, BOLD, INK);
    y += 20;
}

void Renderer::para(const QString &t, double size, const QColor &col)
{
    for (const QString &l : wrap(t, size, SANS, width())) {
        ensure(size + 5);
        text(MARGIN, y + size, l, size, SANS, col);
        y += size + 4;
    }
    y += 2;
}

void Renderer::facts(const QVector<QPair<QString, QString>> &rows)
{
    const double lw = 150;
    for (const auto &r : rows) {
        QStringList ls = wrap(r.second, 9.5, MONO, width() - lw);
        double h = std::max<int>(1, (int)ls.size()) * 12 + 3;
        ensure(h);
        text(MARGIN, y + 10, r.first, 9.5, SANS, MUTED);
        for (int i = 0; i < ls.size(); i++) text(MARGIN + lw, y + 10 + i * 12, ls[i], 9.5, MONO, INK);
        line(MARGIN, y + h - 1, MARGIN + width(), y + h - 1, 0.3, RULE);
        y += h;
    }
    y += 6;
}

void Renderer::table(const QVector<Column> &cols, const QVector<QVector<Cell>> &rows)
{
    double total = 0;
    for (const Column &cl : cols) total += cl.width;
    const double scale = width() / total;
    auto header = [&]() {
        ensure(18 + 32);
        rect(MARGIN, y, width(), 18, 0, PANEL);
        double x = MARGIN;
        for (const Column &cl : cols) {
            double w = cl.width * scale;
            if (cl.right) textRight(x + w - 5, y + 12.5, cl.title, 8.5, BOLD, MUTED);
            else          text(x + 5, y + 12.5, cl.title, 8.5, BOLD, MUTED);
            x += w;
        }
        y += 18;
    };
    header();
    for (int i = 0; i < rows.size(); i++) {
        if (y + 16 > bottom()) { newPage(); header(); }
        if (i % 2 == 1) rect(MARGIN, y, width(), 16, 0, ZEBRA);
        double x = MARGIN;
        for (int j = 0; j < cols.size() && j < rows[i].size(); j++) {
            const Cell &cell = rows[i][j];
            const Column &cl = cols[j];
            double w = cl.width * scale;
            double pad = cell.dot.isValid() ? 14 : 5;
            QString t = fit(cell.text, 9, SANS, w - pad - 5);
            if (cell.dot.isValid()) circle(x + 8, y + 8.5, 3.2, cell.dot);
            if (cl.right) textRight(x + w - 5, y + 11.5, t, 9, SANS, cell.color);
            else          text(x + pad, y + 11.5, t, 9, SANS, cell.color);
            x += w;
        }
        y += 16;
    }
    y += 8;
}

void Renderer::bars(const QVector<Bar> &rows, double lw, double vw)
{
    double bw = width() - lw - vw - 12;
    for (const Bar &b : rows) {
        ensure(18);
        text(MARGIN, y + 11, fit(b.label, 9, SANS, lw - 6), 9, SANS, INK);
        rect(MARGIN + lw, y + 2, bw, 11, 3, PANEL);
        rect(MARGIN + lw, y + 2, std::max(2.0, bw * std::clamp(b.frac, 0.0, 1.0)), 11, 3, b.color);
        textRight(MARGIN + width(), y + 11, b.value, 9, SANS, MUTED);
        y += 17;
    }
    y += 6;
}

void Renderer::cards(const QVector<QPair<QString, QString>> &items, int perRow)
{
    const double g = 8;
    double w = (width() - g * (perRow - 1)) / perRow;
    for (int i = 0; i < items.size(); i += perRow) {
        ensure(46);
        for (int j = 0; j < perRow && i + j < items.size(); j++) {
            double x = MARGIN + j * (w + g);
            rect(x, y, w, 40, 6, PANEL);
            text(x + 8, y + 13, fit(items[i + j].first, 8, SANS, w - 16), 8, SANS, MUTED);
            text(x + 8, y + 31, fit(items[i + j].second, 13, BOLD, w - 16), 13, BOLD, INK);
        }
        y += 48;
    }
    y += 4;
}

void Renderer::legend(const QList<QPair<QString, QColor>> &items)
{
    if (items.isEmpty()) return;
    double itemW = 0;
    for (const auto &it : items) itemW = std::max(itemW, textW(it.first, 8.5, SANS));
    itemW += 22;
    int perRow = std::max(1, (int)(width() / itemW));
    itemW = width() / perRow;
    for (int i = 0; i < items.size(); i++) {
        int col = i % perRow;
        if (col == 0) { ensure(14); if (i) y += 14; }
        double x = MARGIN + col * itemW;
        rect(x, y + 2, 9, 9, 2, items[i].second);
        text(x + 14, y + 10, fit(items[i].first, 8.5, SANS, itemW - 18), 8.5, SANS, INK);
    }
    y += 22;
}

/* Contents titles in page order (identical in both passes). */
QStringList Renderer::contents() const
{
    QStringList t;
    auto add = [&](int s) { if (on(s)) t << QString::fromUtf8(pc_report_section_title(s)); };
    if (o.kind == PC_REPORT_SUMMARY) {
        add(PCR_CIRCLE);
        t << QStringLiteral("At a glance");
        return t;
    }
    add(PCR_FILE); add(PCR_CIRCLE); add(PCR_HOSTS); add(PCR_PAIRS); add(PCR_PORTS);
    add(PCR_PROTOCOLS);
    if (d.tcpConvs > 0) add(PCR_TCP);
    if (!d.expertTypes.isEmpty()) add(PCR_EXPERT);
    add(PCR_CRYPTO);
    add(PCR_GLOSSARY); add(PCR_CLOSING);
    return t;
}

int Renderer::pageOf(const QString &title) const
{
    for (const auto &s : m_plan.sections) if (s.first == title) return s.second;
    return 0;
}

/* ── Cover ────────────────────────────────────────────────────────────── */

void Renderer::cover()
{
    startPage();
    heading.clear();
    rect(0, 0, m_W, 8, 0, TEAL);
    QPixmap logo(":/packetcircle/PacketCircle.png");
    const double bx = MARGIN, by = 56, bw = 120, bh = 96;
    if (!logo.isNull()) {
        QSizeF s = logo.size(); s.scale(bw, bh, Qt::KeepAspectRatio);
        p.drawPixmap(QRectF(bx + (bw - s.width()) / 2, by + (bh - s.height()) / 2, s.width(), s.height()),
                     logo, QRectF(logo.rect()));
    }
    const double x = MARGIN + 144;
    text(x, 92, "PacketCircle", 30, BOLD, INK);
    text(x, 118, QString("%1 report").arg(QString::fromUtf8(pc_report_kind_name(o.kind))), 15, SANS, MUTED);
    text(x, 142, fit(d.fileName, 11, MONO, m_W - x - MARGIN), 11, MONO, TEAL);
    line(MARGIN, 172, m_W - MARGIN, 172, 0.8, RULE);

    double yy = 198;
    int i = 0;
    auto coverLine = [&](const QString &label, const QString &v) {
        if (v.trimmed().isEmpty()) return;
        double size = i == 0 ? 14 : 10.5;
        FontKind f = i == 0 ? BOLD : SANS;
        QString s = i == 0 ? v : label + ": " + v;
        text(MARGIN, yy, fit(s, size, f, width()), size, f, i == 0 ? INK : MUTED);
        yy += 16; i++;
    };
    coverLine(QString(), o.company);
    if (i == 0) i = 1;   /* no company: the other lines stay small */
    coverLine("Prepared by", o.preparedBy);
    coverLine("Project", o.project);
    coverLine("Comments", o.comments);
    y = std::max(yy + 18, 280.0);

    double span = d.lastTs > d.firstTs ? d.lastTs - d.firstTs : 0;
    facts({
        {"Generated", QDateTime::currentDateTime().toString("yyyy-MM-dd HH:mm:ss")},
        {"Capture span", QString("%1 - %2").arg(timeText(d.firstTs), timeText(d.lastTs))},
        {"Duration", durationText(span)},
        {"Packets / bytes", QString("%1 / %2").arg(grouped(d.packets), byteText(d.bytes))},
        {"Conversations", grouped(d.edges.size())},
    });

    QStringList titles = contents();
    if (!titles.isEmpty()) {
        text(MARGIN, y + 14, "Contents", 13, BOLD, INK);
        y += 26;
        for (const QString &t : titles) {
            text(MARGIN, y + 10, t, 10, SANS, INK);
            int pg = pageOf(t);
            textRight(MARGIN + width(), y + 10, pg > 0 ? QString::number(pg) : QString(), 10, SANS, MUTED);
            line(MARGIN, y + 14, MARGIN + width(), y + 14, 0.3, RULE);
            y += 17;
        }
    }
    text(MARGIN, m_H - 40,
         QString("Generated by PacketCircle %1 for Wireshark, from Wireshark's dissection of this capture.")
             .arg(o.version), 8.5, SANS, MUTED);
}

/* ── Sections ─────────────────────────────────────────────────────────── */

void Renderer::fileSummary(bool compact)
{
    double span = d.lastTs > d.firstTs ? d.lastTs - d.firstTs : 0;
    QVector<QPair<QString, QString>> rows;
    rows << QPair<QString, QString>{"File", d.fileName};
    if (!compact) {
        rows << QPair<QString, QString>{"Path", d.filePath.isEmpty() ? "-" : d.filePath}
             << QPair<QString, QString>{"File size", d.fileSize >= 0 ? byteText(d.fileSize) : "-"}
             << QPair<QString, QString>{"SHA-256", d.sha256.isEmpty() ? "-" : d.sha256}
             << QPair<QString, QString>{"File format", d.fileType.isEmpty() ? "-" : d.fileType};
    }
    rows << QPair<QString, QString>{"Encapsulation", d.encap.isEmpty() ? "-" : d.encap}
         << QPair<QString, QString>{"First packet", timeText(d.firstTs)}
         << QPair<QString, QString>{"Last packet", timeText(d.lastTs)}
         << QPair<QString, QString>{"Duration", durationText(span)}
         << QPair<QString, QString>{"Frames in capture", grouped(d.frames)}
         << QPair<QString, QString>{"Packets / bytes analysed", QString("%1 / %2").arg(grouped(d.packets), byteText(d.bytes))};
    if (!d.dfilter.isEmpty()) rows << QPair<QString, QString>{"Display filter", d.dfilter};
    rows << QPair<QString, QString>{"Analysis mode", d.mode}
         << QPair<QString, QString>{"Conversations", grouped(d.edges.size())}
         << QPair<QString, QString>{"Unique hosts", grouped(d.hosts.size())};
    if (!compact) {
        rows << QPair<QString, QString>{"Protocols seen", grouped(d.protoBytes.size())}
             << QPair<QString, QString>{"TCP / UDP ports seen", QString("%1 / %2").arg(d.tcpPorts).arg(d.udpPorts)}
             << QPair<QString, QString>{"Expert errors / warnings / notes",
                    QString("%1 / %2 / %3").arg(grouped(d.sevTotals[PC_EXPERT_SEV_ERROR]),
                                                grouped(d.sevTotals[PC_EXPERT_SEV_WARN]),
                                                grouped(d.sevTotals[PC_EXPERT_SEV_NOTE]))};
    }
    facts(rows);
}

void Renderer::circlePage()
{
    if (!o.circleNote.isEmpty()) para(o.circleNote, 9, MUTED);
    double legendH = 0;
    if (!o.circleLegend.isEmpty()) {
        double itemW = 0;
        for (const auto &it : o.circleLegend) itemW = std::max(itemW, textW(it.first, 8.5, SANS));
        int perRow = std::max(1, (int)(width() / (itemW + 22)));
        legendH = ((o.circleLegend.size() + perRow - 1) / perRow) * 14 + 44;
    }
    if (!o.circle.isNull()) {
        double side = std::min(width(), bottom() - y - legendH - 8);
        if (side > 120) {
            p.drawImage(QRectF(MARGIN + (width() - side) / 2, y, side, side), o.circle);
            y += side + 8;
        }
    } else {
        para("The circle view was not available when the report was made.", 9.5, MUTED);
    }
    if (!o.circleLegend.isEmpty()) {
        /* no h2(): it would keep room for a table and push the legend to a new page */
        text(MARGIN, y + 12, "Protocols on the circle", 12.5, BOLD, INK);
        y += 20;
        legend(o.circleLegend);
    }
}

void Renderer::topHosts(int limit, bool bytesToo)
{
    QVector<Host> hs = d.hosts.mid(0, limit);
    quint64 maxP = 1;
    for (const Host &h : hs) maxP = std::max(maxP, h.packets);
    if (bytesToo) h2("By packets");
    QVector<Bar> rows;
    for (const Host &h : hs) rows.append({h.label, grouped(h.packets), (double)h.packets / maxP, TEAL});
    bars(rows);
    if (!bytesToo) return;
    QVector<Host> hb = d.hosts;
    std::stable_sort(hb.begin(), hb.end(), [](const Host &a, const Host &b) { return a.bytes > b.bytes; });
    hb = hb.mid(0, limit);
    quint64 maxB = 1;
    for (const Host &h : hb) maxB = std::max(maxB, h.bytes);
    h2("By bytes");
    rows.clear();
    for (const Host &h : hb) rows.append({h.label, byteText(h.bytes), (double)h.bytes / maxB, BLUE});
    bars(rows);
    h2("Busiest hosts");
    QVector<QVector<Cell>> t;
    const int fit = std::min((int)hs.size(), rowsFit() + 1);
    for (int i = 0; i < fit; i++) {
        const Host &h = hs[i];
        t.append({c(h.label), c(QString::number(h.convs)), c(grouped(h.packets)), c(byteText(h.bytes))});
    }
    table({{"Host", 260, false}, {"Conversations", 80, true}, {"Packets", 80, true}, {"Bytes", 80, true}}, t);
}

static QString gradeText(const pc_tcp_quality_t &q)
{
    if (!q.valid) return QStringLiteral("-");
    return QString("%1 %2").arg(QString::fromUtf8(q.grade)).arg(q.score);
}

static QString gradeShort(const pc_tcp_quality_t &q)
{
    return q.valid ? QString::number(q.score) : QStringLiteral("-");
}

/* Table rows that still fit on this page (header + note line included). */
int Renderer::rowsFit() const
{
    return std::max(5, (int)((bottom() - y - 18 - 8 - 22) / 16));
}

void Renderer::pairs(int limit)
{
    QVector<QVector<Cell>> rows;
    for (int i = 0; i < d.edges.size() && i < limit; i++) {
        const Edge &e = d.edges[i];
        rows.append({c(e.hostA), c(e.hostB), dot(e.proto, protoColor(e.proto)),
                     c(grouped(e.packets)), c(byteText(e.bytes)),
                     c(durationText(e.lastTs > e.firstTs ? e.lastTs - e.firstTs : 0)),
                     dot(gradeText(e.q), gradeColor(e.q))});
    }
    table({{"Host A", 140, false}, {"Host B", 140, false}, {"Protocol", 70, false},
           {"Packets", 55, true}, {"Bytes", 60, true}, {"Duration", 65, true}, {"TCP grade", 100, false}}, rows);
    if (d.edges.size() > limit)
        para(QString("%1 more conversations are not listed: this table shows the busiest ones.")
                 .arg(d.edges.size() - limit), 8.8, MUTED);
}

void Renderer::portsSec()
{
    if (d.ports.isEmpty()) { para("No TCP or UDP destination ports were seen.", 9.5, MUTED); return; }
    auto label = [](const Port &pt) {
        QString tr = pt.tcp && pt.udp ? "tcp/udp" : pt.udp ? "udp" : "tcp";
        return QString("%1/%2%3").arg(pt.port).arg(tr).arg(pt.service.isEmpty() ? QString() : "  " + pt.service);
    };
    h2("Busiest destination ports");
    quint64 maxP = std::max<quint64>(1, d.ports.first().packets);
    QVector<Bar> rows;
    for (int i = 0; i < d.ports.size() && i < 12; i++)
        rows.append({label(d.ports[i]), grouped(d.ports[i].packets), (double)d.ports[i].packets / maxP, TEAL});
    bars(rows, 170);
    h2("Port table");
    const int limit = rowsFit();
    QVector<QVector<Cell>> t;
    for (int i = 0; i < d.ports.size() && i < limit; i++) {
        const Port &pt = d.ports[i];
        t.append({c(QString::number(pt.port)), c(pt.tcp && pt.udp ? "TCP+UDP" : pt.udp ? "UDP" : "TCP"),
                  c(pt.service.isEmpty() ? "-" : pt.service), c(grouped(pt.packets)), c(QString::number(pt.convs))});
    }
    table({{"Port", 60, false}, {"Transport", 70, false}, {"Service", 160, false},
           {"Packets", 90, true}, {"Conversations", 90, true}}, t);
    if (d.ports.size() > limit)
        para(QString("%1 more ports are not listed.").arg(d.ports.size() - limit), 8.8, MUTED);
}

void Renderer::protocols(int limit, bool withTable)
{
    quint64 total = 0;
    for (const Proto &pr : d.protoBytes) total += pr.bytes;
    total = std::max<quint64>(total, 1);
    QVector<Bar> rows;
    for (int i = 0; i < d.protoBytes.size() && i < limit; i++) {
        const Proto &pr = d.protoBytes[i];
        rows.append({pr.name, QString("%1  %2%").arg(byteText(pr.bytes)).arg(100.0 * pr.bytes / total, 0, 'f', 1),
                     (double)pr.bytes / total, protoColor(pr.name)});
    }
    if (withTable) h2("Bytes by protocol");
    bars(rows);
    if (!withTable) return;
    h2("Conversations by main protocol");
    QVector<QVector<Cell>> t;
    for (const Proto &pr : d.protoConvs)
        t.append({dot(pr.name, protoColor(pr.name)), c(QString::number(pr.convs)), c(grouped(pr.packets)), c(byteText(pr.bytes))});
    table({{"Protocol", 200, false}, {"Conversations", 90, true}, {"Packets", 90, true}, {"Bytes", 90, true}}, t);
}

void Renderer::qualityBasis()
{
    QString t = QString("TCP Quality score: 100 minus penalties, computed over both directions of a conversation (")
              + d.scoreRules.join("; ")
              + QString("). Grades: Excellent %1+, Good %2+, Fair %3+, Poor below.")
                    .arg(PC_TCPQ_EXCELLENT_MIN).arg(PC_TCPQ_GOOD_MIN).arg(PC_TCPQ_FAIR_MIN);
    para(t, 8.5, MUTED);
}

void Renderer::tcpCards(bool full)
{
    const pc_tcp_quality_t &s = d.tcpSum;
    QVector<QPair<QString, QString>> items = {
        {"TCP conversations", grouped(d.tcpConvs)},
        {"Median ACK RTT", msText(d.rttMedian)},
        {"p95 ACK RTT", msText(d.rttP95)},
        {"Endpoint retransmissions", grouped(s.retrans)},
        {"Abrupt resets (RST)", grouped(s.rst_abort)},
        {"Zero window", grouped(s.zero_window)},
    };
    if (full) {
        items << QPair<QString, QString>{"Median handshake RTT", msText(d.hsMedian)}
              << QPair<QString, QString>{"Highest ACK RTT (avg)", msText(d.rttMax)}
              << QPair<QString, QString>{"SYN / FIN / RST", QString("%1 / %2 / %3").arg(grouped(d.syn), grouped(d.fin), grouped(s.rst))}
              << QPair<QString, QString>{"Retransmissions (Wireshark)", grouped(s.ws_retrans)}
              << QPair<QString, QString>{"Fast retransmissions", grouped(s.fast_retrans)}
              << QPair<QString, QString>{"Spurious retransmissions", grouped(s.spurious)}
              << QPair<QString, QString>{"Capture duplicates", grouped(s.capture_dup)}
              << QPair<QString, QString>{"Previous segment not captured", grouped(s.lost_segment)}
              << QPair<QString, QString>{"ACKed unseen segment", grouped(s.ack_lost)}
              << QPair<QString, QString>{"Duplicate ACKs", grouped(s.dup_ack)}
              << QPair<QString, QString>{"Out-of-order", grouped(s.out_of_order)}
              << QPair<QString, QString>{"Window full", grouped(s.window_full)}
              << QPair<QString, QString>{"RST refused / web teardown", QString("%1 / %2").arg(grouped(s.rst_refused), grouped(s.rst_teardown))}
              << QPair<QString, QString>{"Unanswered SYN", grouped(s.syn_unanswered)}
              << QPair<QString, QString>{"Keep-alive", grouped(s.keep_alive)};
    }
    cards(items, 3);
}

void Renderer::problemTable(int limit, bool withWindow)
{
    QVector<QVector<Cell>> rows;
    for (int i = 0; i < d.problems.size() && i < limit; i++) {
        const Edge &e = d.edges[d.problems[i]];
        QVector<Cell> r = {c(e.label()), dot(gradeText(e.q), gradeColor(e.q)), c(grouped(e.q.retrans)),
                           c(grouped(e.q.rst_abort)), c(grouped(e.q.zero_window)), c(msText(e.q.hs_rtt_ms))};
        if (withWindow) r.append(c(e.winMin == UINT_MAX ? "-" : grouped(e.winMin)));
        rows.append(r);
    }
    QVector<Column> cols = {{"Conversation", 205, false}, {"Grade", 85, false}, {"Retx", 38, true},
                            {"Abrupt RST", 62, true}, {"Zero win", 52, true}, {"Handshake", 62, true}};
    if (withWindow) cols.append({"Min window", 64, true});
    table(cols, rows);
    if (d.problems.size() > limit)
        para(QString("%1 more conversations scored below Excellent.").arg(d.problems.size() - limit), 8.8, MUTED);
}

void Renderer::tcp()
{
    tcpCards(true);
    h2("Session quality");
    qualityBasis();
    const char *gn[4] = {"Excellent", "Good", "Fair", "Poor"};
    const QColor gc[4] = {QColor(0, 200, 80), QColor(160, 220, 0), QColor(255, 165, 0), QColor(220, 40, 40)};
    int maxG = std::max(1, *std::max_element(d.grades, d.grades + 4));
    QVector<Bar> rows;
    for (int i = 0; i < 4; i++) rows.append({gn[i], QString::number(d.grades[i]), (double)d.grades[i] / maxG, gc[i]});
    bars(rows);

    h2("Smallest advertised receive window per conversation");
    const char *wn[5] = {"zero", "1 - 4 KB", "4 - 32 KB", "32 - 64 KB", "64 KB and more"};
    int maxW = std::max(1, *std::max_element(d.winBuckets, d.winBuckets + 5));
    rows.clear();
    for (int i = 0; i < 5; i++) rows.append({wn[i], QString::number(d.winBuckets[i]), (double)d.winBuckets[i] / maxW, i == 0 ? RED : TEAL});
    bars(rows);

    if (!d.problems.isEmpty()) {
        h2("Conversations to look at first");
        problemTable(20, true);
    }
    if (!d.busyTcp.isEmpty()) {
        h2("Busiest TCP conversations");
        QVector<QVector<Cell>> t;
        for (int i = 0; i < d.busyTcp.size() && i < 15; i++) {
            const Edge &e = d.edges[d.busyTcp[i]];
            t.append({c(e.label()), c(e.proto), c(grouped(e.packets)), c(byteText(e.bytes)), c(msText(e.ackRtt)),
                      c(QString("%1/%2/%3").arg(e.syn).arg(e.fin).arg(e.rst)), dot(gradeText(e.q), gradeColor(e.q))});
        }
        table({{"Conversation", 190, false}, {"Protocol", 50, false}, {"Packets", 48, true}, {"Bytes", 52, true},
               {"ACK RTT", 55, true}, {"S/F/R", 48, true}, {"Grade", 90, false}}, t);
    }
}

void Renderer::expertTypeTable(int limit)
{
    QVector<QVector<Cell>> rows;
    for (int i = 0; i < d.expertTypes.size() && i < limit; i++) {
        const ExpertType &t = d.expertTypes[i];
        rows.append({c(t.summary), dot(sevName(t.sev), sevColor(t.sev)),
                     c(QString::fromUtf8(packet_analyzer_expert_group_name(t.group))),
                     c(QString::number(t.convs)), c(grouped(t.count))});
    }
    table({{"Finding", 245, false}, {"Severity", 72, false}, {"Group", 83, false},
           {"Conversations", 65, true}, {"Count", 55, true}}, rows);
}

void Renderer::expert()
{
    cards({{"Errors", grouped(d.sevTotals[PC_EXPERT_SEV_ERROR])},
           {"Warnings", grouped(d.sevTotals[PC_EXPERT_SEV_WARN])},
           {"Notes", grouped(d.sevTotals[PC_EXPERT_SEV_NOTE])},
           {"Chats", grouped(d.sevTotals[PC_EXPERT_SEV_CHAT])}}, 4);

    h2("Finding types");
    int shown = 0;
    for (const ExpertType &t : d.expertTypes) {
        if (t.sev < PC_EXPERT_SEV_NOTE || shown >= 16) break;
        shown++;
        const char *meaning = nullptr, *harmless = nullptr;
        packet_analyzer_expert_guide(t.key.toUtf8().constData(), &meaning, &harmless);
        double w = width() - 20;
        QStringList lm = meaning ? wrap(QString("What it means: %1").arg(QString::fromUtf8(meaning)), 8.8, SANS, w) : QStringList();
        QStringList lh = harmless ? wrap(QString("Often harmless when: %1").arg(QString::fromUtf8(harmless)), 8.8, SANS, w) : QStringList();
        double h = 34 + (lm.size() + lh.size()) * 11 + 8;
        ensure(h + 6);
        QColor sc = sevColor(t.sev);
        rect(MARGIN, y, width(), h, 6, PANEL);
        rect(MARGIN, y, 3, h, 0, sc);
        QString right = QString("%1  %2  x%3").arg(sevName(t.sev),
                            QString::fromUtf8(packet_analyzer_expert_group_name(t.group)), grouped(t.count));
        double rw = textW(right, 8.5, BOLD);
        text(MARGIN + 12, y + 15, fit(t.summary, 10.5, BOLD, w - rw - 20), 10.5, BOLD, INK);
        textRight(MARGIN + width() - 8, y + 15, right, 8.5, BOLD, sc);
        QString where = t.convs == 1 ? QString("%1  -  in %2").arg(t.key, t.example)
                                     : QString("%1  -  in %2 conversations, e.g. %3").arg(t.key).arg(t.convs).arg(t.example);
        text(MARGIN + 12, y + 28, fit(where, 8.5, MONO, w), 8.5, MONO, MUTED);
        double yy = y + 42;
        for (const QString &l : lm + lh) { text(MARGIN + 12, yy, l, 8.8, SANS, INK); yy += 11; }
        y += h + 6;
    }
    if (d.expertTypes.size() > shown) {
        h2("All finding types");
        expertTypeTable(60);
    }
    if (!d.findings.isEmpty()) {
        h2("Warnings and errors by conversation");
        QVector<QVector<Cell>> rows;
        const int limit = 80;
        for (int i = 0; i < d.findings.size() && i < limit; i++) {
            const ExpertFinding &f = d.findings[i];
            const Edge &e = d.edges[f.edge];
            rows.append({c(e.label()), c(e.proto), dot(gradeShort(e.q), gradeColor(e.q)),
                         dot(sevName(f.sev), sevColor(f.sev)), c(f.summary), c(grouped(f.count))});
        }
        table({{"Conversation", 170, false}, {"Protocol", 48, false}, {"TCP", 40, false},
               {"Severity", 66, false}, {"Finding", 175, false}, {"Count", 40, true}}, rows);
        if (d.findings.size() > limit)
            para(QString("%1 more findings are not listed.").arg(d.findings.size() - limit), 8.8, MUTED);
    }
}

/* The colour-coded rating of every session, the reasons, and how to read them. */
void Renderer::strength()
{
    auto bare = [](const QString &s) { int q = s.indexOf(QStringLiteral(" (")); return q > 0 ? s.left(q) : s; };
    QList<PcRated> ratings, tls;
    for (const PcCryptoRow &r : o.crypto)
        tls.append(pc_rate_tls_session(r.version, r.cipher, r.kex, r.certKey, r.rsaBits,
                                       r.sig.isEmpty() ? r.signedWith : r.sig));
    ratings = tls;
    for (const PcSshRow &s : o.ssh) ratings.append(s.result.rated);

    int n[PC_RATINGS] = {0, 0, 0, 0};
    for (const PcRated &x : ratings) n[x.rating]++;
    QVector<QPair<QString, QString>> counts;
    for (int i = 0; i < PC_RATINGS; i++) counts.append({pc_rating_label(PcRating(i)), grouped(n[i])});
    cards(counts, 4);

    h2("How to read the ratings");
    para("The rating answers one question: how hard would it be to break the encryption of this session? It is the weakest "
         "of the protocol version, cipher suite or algorithms, key-exchange group, certificate key and signature that the capture shows.",
         9.5, MUTED);
    for (int i = 0; i < PC_RATINGS; i++)
        para(QString("%1: %2").arg(pc_rating_label(PcRating(i)), pc_rating_meaning(PcRating(i))), 9.5, pc_rating_color(PcRating(i)));
    para("Not covered: flaws in a particular program, the strength of passwords and keys you cannot see, algorithms that were "
         "offered but not chosen, and future quantum computers, which would break today's elliptic-curve, Diffie-Hellman and RSA "
         "key exchanges (post-quantum hybrids such as X25519MLKEM768 protect against that).", 8.8, MUTED);

    if (!o.crypto.isEmpty()) {
        h2("TLS sessions by strength");
        QVector<QVector<Cell>> t;
        for (int i = 0; i < o.crypto.size(); i++) {
            const PcCryptoRow &r = o.crypto[i];
            const QColor col = pc_rating_color(tls[i].rating);
            QString ver = bare(r.version);
            ver.remove(QStringLiteral("TLS "));
            t.append({c(QString("%1 <-> %2 :%3").arg(r.a, r.b).arg(r.port)), c(ver),
                      c(r.cipher.isEmpty() ? QStringLiteral("-") : bare(r.cipher)),
                      Cell{pc_rating_label(tls[i].rating), col, col}});
        }
        table({{"Conversation", 150, false}, {"TLS", 36, false}, {"Cipher suite", 232, false}, {"Strength", 68, false}}, t);
    }
    if (!o.ssh.isEmpty()) {
        h2("SSH sessions by strength");
        for (const PcSshRow &s : o.ssh) {
            const PcSshResult &x = s.result;
            para(QString("%1 -> %2 :%3   %4").arg(s.client, s.server).arg(s.port).arg(pc_rating_label(x.rated.rating)),
                 10, pc_rating_color(x.rated.rating));
            auto both = [](const QString *v) { return v[0] == v[1] ? v[0] : v[0] + " / " + v[1]; };
            const bool aead = pc_ssh_is_aead(x.cipher[0]) && pc_ssh_is_aead(x.cipher[1]);
            para(QString("Key exchange %1; host key %2; cipher %3; MAC %4.  %5")
                 .arg(x.kex, x.hostKey, both(x.cipher), aead ? QStringLiteral("built into the cipher") : both(x.mac), s.banner),
                 8.8, MUTED);
        }
    }

    /* every reservation once, with how many sessions it concerns */
    struct Why { PcRating rating; QString text; int n; };
    QList<Why> why;
    for (const PcRated &x : ratings)
        for (const PcReason &reason : x.reasons) {
            int i = 0;
            while (i < why.size() && why[i].text != reason.why) i++;
            if (i < why.size()) why[i].n++;
            else why.append({reason.rating, reason.why, 1});
        }
    std::stable_sort(why.begin(), why.end(), [](const Why &a, const Why &b) {
        return a.rating != b.rating ? a.rating > b.rating : a.n > b.n;
    });
    if (!why.isEmpty()) {
        h2("Why sessions are not rated Excellent");
        for (const Why &w : why)
            para(QString("%1 (%2 %3): %4").arg(pc_rating_label(w.rating)).arg(w.n)
                 .arg(w.n == 1 ? "session" : "sessions", w.text), 9.5, pc_rating_color(w.rating));
    }
}

void Renderer::crypto()
{
    const QList<PcCryptoRow> &rows = o.crypto;
    if (rows.isEmpty() && o.ssh.isEmpty()) {
        para(QString("No TLS or SSH handshakes were found in the %1 connections examined. Encrypted sessions that start before "
                     "the capture, or ports Wireshark does not decode as TLS or SSH, are not visible here.").arg(o.cryptoScanned), 9.5, MUTED);
        return;
    }
    strength();
    if (rows.isEmpty()) return;
    h2("TLS: elliptic curves and RSA");
    int ec = 0, p256 = 0, rsa = 0, rsaWeak = 0;
    for (const PcCryptoRow &r : rows) {
        if (r.rsaBits) { rsa++; if (r.rsaBits < 2048) rsaWeak++; }
        if (r.kexEC || r.certEC || r.sigEC) ec++;
        if (r.kexP256 || r.certP256 || r.sigP256) p256++;
    }
    cards({{"TLS sessions", grouped(rows.size())},
           {"Using elliptic curves", grouped(ec)},
           {"Using P-256", grouped(p256)},
           {"Without EC", grouped(rows.size() - ec)},
           {"RSA certificate keys", rsa ? QString("%1 (%2 below 2048 bits)").arg(grouped(rsa)).arg(rsaWeak) : QStringLiteral("0")}}, 3);
    QVector<QVector<Cell>> t;
    for (const PcCryptoRow &r : rows) {
        const bool anyEC = r.kexEC || r.certEC || r.sigEC;
        const bool anyP = r.kexP256 || r.certP256 || r.sigP256;
        QString flag = anyP ? "P-256" : (anyEC ? "EC" : "no EC");
        QColor fc = anyP ? RED : GREY;
        QString conv = QString("%1 <-> %2 :%3").arg(r.a, r.b).arg(r.port);
        QString cert = r.certSeen ? r.certKey : (r.version.contains("1.3") ? QStringLiteral("encrypted") : QStringLiteral("not seen"));
        QString ver = r.version;
        int p = ver.indexOf(" (");
        if (p > 0) ver = ver.left(p);
        ver.remove(QStringLiteral("TLS "));
        auto bare = [](QString s) { int q = s.indexOf(" ("); return q > 0 ? s.left(q) : s; };
        const QString kex = r.kex.isEmpty() ? QStringLiteral("-") : bare(r.kex);
        const QString sig = r.sig.isEmpty() ? QStringLiteral("-") : bare(r.sig);
        t.append({c(conv), c(ver), Cell{kex, r.kexP256 ? RED : INK, QColor()},
                  Cell{cert, r.certP256 ? RED : (r.rsaBits && r.rsaBits < 2048 ? AMBER : INK), QColor()},
                  Cell{sig, r.sigP256 ? RED : INK, QColor()}, dot(flag, fc)});
    }
    h2("TLS key exchange, certificate and signature");
    table({{"Conversation", 140, false}, {"TLS", 36, false}, {"Key exchange", 66, false},
           {"Certificate key", 76, false}, {"Signature", 116, false}, {"Flag", 52, false}}, t);
    para("Red marks P-256 (secp256r1 / prime256v1), including hybrid groups that contain it. Other elliptic curves "
         "(x25519, P-384, ECDSA ...) are listed as EC and not flagged. The certificate column also gives the size of RSA keys; amber means below 2048 bits. In TLS 1.3 the certificate and the handshake signature are encrypted: only the key-exchange group is visible there, unless the capture has decryption keys.",
         8.8, MUTED);
    /* __DATE__ is "Dec  3 2026": the day this file was compiled. */
    const QDate built = QLocale::c().toDate(QString::fromLatin1(__DATE__).simplified(), QStringLiteral("MMM d yyyy"));
    para(QString("As of %1, the date of this build, there is no public proof that P-256 has been broken (by AI or otherwise).")
         .arg(built.toString(Qt::ISODate)), 8.8, MUTED);
}

void Renderer::glossary()
{
    const QString tcpT = QString::fromUtf8(pc_report_section_title(PCR_TCP));
    const QString expT = QString::fromUtf8(pc_report_section_title(PCR_EXPERT));
    const QString pairT = QString::fromUtf8(pc_report_section_title(PCR_PAIRS));
    const QString protT = QString::fromUtf8(pc_report_section_title(PCR_PROTOCOLS));
    struct T { const char *term, *def; QString sec; };
    const T terms[] = {
        {"Conversation", "Both directions between two hosts merged into one row (A ↔ B).", pairT},
        {"Main protocol", "The protocol PacketCircle assigns to a conversation: the highest protocol Wireshark decoded in its busier direction.", protT},
        {"TCP Quality score", "0-100 per TCP conversation: 100 minus penalties for an abrupt reset, the endpoint retransmission rate, zero-window events and a slow handshake.", tcpT},
        {"Grade", "Excellent / Good / Fair / Poor: the band of the TCP Quality score, as stated on the TCP page.", tcpT},
        {"ACK RTT", "Time between a TCP segment and the ACK that covers it (Wireshark tcp.analysis.ack_rtt), averaged per conversation.", tcpT},
        {"Handshake RTT", "Time from SYN to SYN/ACK: the server's response time as seen at the capture point.", tcpT},
        {"Endpoint retransmission", "The sender resent data (same sequence number, new IP ID): loss or delay on the path.", tcpT},
        {"Capture duplicate", "The same segment seen twice by the capture (same IP ID), often a SPAN or mirror copy, not a resend.", tcpT},
        {"Spurious retransmission", "Data resent after it had already been acknowledged.", tcpT},
        {"Previous segment not captured", "A gap in the sequence numbers: the capture missed bytes, or they were lost before the capture point.", tcpT},
        {"ACKed unseen segment", "An ACK for bytes the capture never saw: the capture missed packets.", tcpT},
        {"Zero window", "The receiver advertised a window of 0: it cannot take more data yet.", tcpT},
        {"Abrupt reset", "An RST after the handshake that ends a connection without a normal close.", tcpT},
        {"Expert severity", "Wireshark's rating of a finding: Error, Warning, Note, Chat (and Comment).", expT},
    };
    for (const T &t : terms) {
        QStringList ls = wrap(QString::fromUtf8(t.def), 9, SANS, width() - 190);
        ensure(ls.size() * 11 + 8);
        text(MARGIN, y + 10, fit(QString::fromUtf8(t.term), 9.5, BOLD, 145), 9.5, BOLD, INK);
        for (int i = 0; i < ls.size(); i++) text(MARGIN + 150, y + 10 + i * 11, ls[i], 9, SANS, INK);
        int pg = pageOf(t.sec);
        if (pg > 0) textRight(MARGIN + width(), y + 10, QString("p. %1").arg(pg), 8.5, SANS, MUTED);
        y += ls.size() * 11 + 7;
    }
}

void Renderer::closing()
{
    QVector<QPair<QString, QString>> items = {
        {"Packets", grouped(d.packets)},
        {"Bytes", byteText(d.bytes)},
        {"Conversations", grouped(d.edges.size())},
        {"TCP conversations", grouped(d.tcpConvs)},
        {"Fair / Poor TCP grades", QString("%1 / %2").arg(d.grades[2]).arg(d.grades[3])},
        {"Abrupt resets", grouped(d.tcpSum.rst_abort)},
        {"Expert errors / warnings", QString("%1 / %2").arg(grouped(d.sevTotals[PC_EXPERT_SEV_ERROR]),
                                                           grouped(d.sevTotals[PC_EXPERT_SEV_WARN]))},
    };
    if (!d.hosts.isEmpty()) items << QPair<QString, QString>{"Busiest host", d.hosts.first().label};
    if (!d.edges.isEmpty()) items << QPair<QString, QString>{"Busiest conversation main protocol", d.edges.first().proto};
    cards(items, 3);
    para("Look for outliers: one host dominating, many Fair or Poor TCP grades, abrupt resets, zero windows, "
         "cleartext services on sensitive segments. Open the conversation in PacketCircle (TCP Details, TCP Stats, "
         "Follow TCP) or filter it in Wireshark to confirm a finding.", 9.5, INK);
}

void Renderer::summaryReport()
{
    if (on(PCR_CIRCLE)) { section(PCR_CIRCLE); circlePage(); }
    heading = QStringLiteral("At a glance");
    newPage();
    seen.sections.append({heading, pages});
    text(MARGIN, y + 14, heading, 20, BOLD, INK);
    y += 30;
    if (on(PCR_FILE)) fileSummary(true);
    if (on(PCR_HOSTS) && !d.hosts.isEmpty()) { h2("Top hosts (packets)"); topHosts(8, false); }
    if (on(PCR_PROTOCOLS) && !d.protoBytes.isEmpty()) { h2("Top protocols (bytes)"); protocols(8, false); }
    if (on(PCR_PAIRS) && !d.edges.isEmpty()) { h2("Busiest conversations"); pairs(10); }
    if (on(PCR_TCP) && d.tcpConvs > 0) {
        h2("TCP health");
        qualityBasis();
        tcpCards(false);
        if (!d.problems.isEmpty()) { h2("Conversations to look at first"); problemTable(6, false); }
    }
    if (on(PCR_EXPERT) && !d.expertTypes.isEmpty()) { h2("Expert findings"); expertTypeTable(8); }
    if (on(PCR_CRYPTO)) { h2("Cryptography and cipher strength"); crypto(); }
    if (on(PCR_CLOSING)) { h2("Summary"); closing(); }
}

void Renderer::fullReport()
{
    if (on(PCR_FILE))      { section(PCR_FILE); fileSummary(false); }
    if (on(PCR_CIRCLE))    { section(PCR_CIRCLE); circlePage(); }
    if (on(PCR_HOSTS))     { section(PCR_HOSTS); topHosts(10, true); }
    if (on(PCR_PAIRS))     { section(PCR_PAIRS); pairs(rowsFit()); }
    if (on(PCR_PORTS))     { section(PCR_PORTS); portsSec(); }
    if (on(PCR_PROTOCOLS)) { section(PCR_PROTOCOLS); protocols(16, true); }
    if (on(PCR_TCP) && d.tcpConvs > 0)              { section(PCR_TCP); tcp(); }
    if (on(PCR_EXPERT) && !d.expertTypes.isEmpty()) { section(PCR_EXPERT); expert(); }
    if (on(PCR_CRYPTO))    { section(PCR_CRYPTO); crypto(); }
    if (on(PCR_GLOSSARY))  { section(PCR_GLOSSARY); glossary(); }
    if (on(PCR_CLOSING))   { section(PCR_CLOSING); closing(); }
}

bool Renderer::run()
{
    if (!p.begin(m_w)) return false;
    p.setRenderHint(QPainter::Antialiasing);
    p.setRenderHint(QPainter::SmoothPixmapTransform);
    cover();
    if (o.kind == PC_REPORT_SUMMARY) summaryReport();
    else                             fullReport();
    seen.total = pages;
    p.end();
    return true;
}

void setupWriter(QPdfWriter &w, const PcReportOptions &o, const Data &d)
{
    w.setPageSize(QPageSize(o.paper == 1 ? QPageSize::Legal : QPageSize::A4));
    w.setPageOrientation(QPageLayout::Portrait);
    w.setPageMargins(QMarginsF(0, 0, 0, 0), QPageLayout::Point);
    w.setResolution(RES);
    w.setTitle(QString("PacketCircle %1 report - %2").arg(QString::fromUtf8(pc_report_kind_name(o.kind)), d.fileName));
    w.setCreator(QString("PacketCircle %1").arg(o.version));
}

} /* namespace */

/* ── Public API ───────────────────────────────────────────────────────── */

const char *pc_report_section_title(int s)
{
    switch (s) {
    case PCR_FILE:      return "Capture file summary";
    case PCR_CIRCLE:    return "Communication circle";
    case PCR_HOSTS:     return "Top hosts";
    case PCR_PAIRS:     return "Top IP pairs";
    case PCR_PORTS:     return "Port analysis";
    case PCR_PROTOCOLS: return "Top protocols";
    case PCR_TCP:       return "TCP analysis";
    case PCR_EXPERT:    return "Expert findings";
    case PCR_CRYPTO:    return "Cryptography and cipher strength";
    case PCR_GLOSSARY:  return "Field glossary";
    case PCR_CLOSING:   return "Summary";
    default:            return "";
    }
}

const char *pc_report_kind_name(int kind)
{
    switch (kind) {
    case PC_REPORT_DETAILED:    return "Detailed";
    case PC_REPORT_FIELD_GUIDE: return "Field guide";
    default:                    return "Summary";
    }
}

const char *pc_report_kind_detail(int kind)
{
    switch (kind) {
    case PC_REPORT_DETAILED:
        return "Full report, one section per page: file facts, circle, hosts, conversations, ports, protocols, TCP and Expert findings.";
    case PC_REPORT_FIELD_GUIDE:
        return "The detailed report plus a \"how to read\" note on every section and a glossary of the metrics used.";
    default:
        return "Cover, the circle and an \"At a glance\" page: capture facts, top hosts, protocols, conversations, TCP health and Expert findings.";
    }
}

bool pc_report_section_in_kind(int s, int kind)
{
    switch (s) {
    case PCR_PORTS:    return kind != PC_REPORT_SUMMARY;
    case PCR_GLOSSARY: return kind == PC_REPORT_FIELD_GUIDE;
    default:           return s >= 0 && s < PCR_COUNT;
    }
}

bool pc_write_report(const QString &path, const analysis_result_t *result,
                     const PcReportOptions &options, QString *error)
{
    Data d;
    buildData(d, result);

    /* Pass 1: learn the pages. */
    Plan plan;
    {
        QBuffer buf;
        buf.open(QIODevice::WriteOnly);
        QPdfWriter w(&buf);
        setupWriter(w, options, d);
        Renderer r(&w, d, options, Plan());
        if (!r.run()) { if (error) *error = "Could not lay out the report."; return false; }
        plan = r.seen;
    }

    /* Pass 2: the real file. */
    QFile f(path);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        if (error) *error = f.errorString();
        return false;
    }
    {
        QPdfWriter w(&f);
        setupWriter(w, options, d);
        Renderer r(&w, d, options, plan);
        if (!r.run()) { if (error) *error = "Could not write the PDF."; return false; }
    }
    f.close();
    return true;
}
