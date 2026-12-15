/*
 * PacketCircle - PDF report (modelled on the PacketCircle Native reports)
 *
 * Copyright (C) 2026 Walter Hofstetter
 * https://github.com/netwho/PacketCircle
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef PC_REPORT_H
#define PC_REPORT_H

#include "pc_cipher.h"
#include <QString>
#include <QImage>
#include <QList>
#include <QPair>
#include <QColor>
#include <QVector>

#include "packet_analyzer.h"

/* Report types, as in the native app. */
enum PcReportKind {
    PC_REPORT_SUMMARY = 0,     /* cover, circle, "At a glance"                   */
    PC_REPORT_DETAILED,        /* one section per page                           */
    PC_REPORT_FIELD_GUIDE,     /* detailed + "how to read" notes + glossary      */
    PC_REPORT_KIND_COUNT
};

/* Sections the user can switch on or off. */
enum PcReportSection {
    PCR_FILE = 0,
    PCR_CIRCLE,
    PCR_HOSTS,
    PCR_PAIRS,
    PCR_PORTS,
    PCR_PROTOCOLS,
    PCR_TCP,
    PCR_EXPERT,
    PCR_CRYPTO,                /* EC / P-256 usage in TLS sessions (off by default) */
    PCR_GLOSSARY,
    PCR_CLOSING,
    PCR_COUNT
};

/* One TLS session for the Cryptography section (filled by the UI from the capture). */
struct PcCryptoRow {
    QString a, b;              /* endpoints (display names) */
    int     port = 0;
    QString sni, version, cipher;
    QString kex;               /* key-exchange group, e.g. "secp256r1 (23)" */
    QString certKey;           /* e.g. "EC secp256r1" / "RSA" (leaf certificate) */
    QString sig;               /* signature algorithm */
    bool kexEC = false, certEC = false, sigEC = false;
    bool kexP256 = false, certP256 = false, sigP256 = false;
    unsigned rsaBits = 0;      /* RSA modulus size of the leaf certificate (0 = not RSA / not seen) */
    bool certSeen = false;     /* a certificate was visible (not encrypted TLS 1.3) */
    QString signedWith;        /* certificate signature, used when the handshake shows none */
};

/* One SSH connection whose algorithm negotiation was captured. */
struct PcSshRow {
    QString client, server;    /* endpoints (display names) */
    int     port = 0;          /* server port */
    QString banner;            /* server identification string */
    PcSshResult result;
};

struct PcReportOptions {
    int  kind  = PC_REPORT_SUMMARY;
    int  paper = 0;                       /* 0 = A4, 1 = US Legal */
    bool include[PCR_COUNT];              /* sections switched on */

    QString company, preparedBy, project, comments;   /* cover */
    QString version;                                  /* "v.0.6.3" */

    QImage  circle;                                   /* rendered circle view (may be null) */
    QList<QPair<QString, QColor>> circleLegend;       /* protocol colours on the circle */
    QString circleNote;                               /* "Top 25 pairs by packets" … */

    QList<PcCryptoRow> crypto;                        /* TLS sessions analysed (PCR_CRYPTO) */
    int     cryptoScanned = 0;                        /* connections examined for TLS      */
    QList<PcSshRow> ssh;                              /* SSH sessions (PCR_CRYPTO)          */

    PcReportOptions() { for (bool &b : include) b = true; include[PCR_CRYPTO] = false; }
};

const char *pc_report_section_title(int section);
const char *pc_report_kind_name(int kind);
const char *pc_report_kind_detail(int kind);
/* Can this section appear in a report of this kind? */
bool pc_report_section_in_kind(int section, int kind);

/* Write the report. Returns false (and sets *error) when the file cannot be written. */
bool pc_write_report(const QString &path, const analysis_result_t *result,
                     const PcReportOptions &options, QString *error);

#endif /* PC_REPORT_H */
