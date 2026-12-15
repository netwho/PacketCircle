/* pc_cipher.h - how hard a TLS / SSL / SSH session would be to break.
 * Same rules and wording as PacketCircle Native (dissect/cipher_rating.rs). */
#ifndef PC_CIPHER_H
#define PC_CIPHER_H

#include <QString>
#include <QStringList>
#include <QColor>
#include <QList>

/* Worst last, so the rating of a session is the maximum of its parts. */
enum PcRating { PC_EXCELLENT = 0, PC_GOOD, PC_WEAK, PC_SUSPICIOUS, PC_RATINGS };

struct PcReason { PcRating rating; QString why; };

struct PcRated {
    PcRating rating = PC_EXCELLENT;
    QList<PcReason> reasons;                 /* worst first; empty when Excellent */
    void add(PcRating r, const QString &why);
    void merge(const PcRated &other);
    QString why() const;                     /* all reasons in one line */
};

const char *pc_rating_label(PcRating r);
QColor      pc_rating_color(PcRating r);     /* green to red */
const char *pc_rating_meaning(PcRating r);

PcRated pc_rate_tls_suite(const QString &name);     /* a trailing " (0x....)" is ignored */
PcRated pc_rate_tls_version(const QString &version);
PcRated pc_rate_tls_group(const QString &group);
/* certKey: "RSA ...", "EC <curve>", ...; rsaBits: RSA modulus size or 0 */
PcRated pc_rate_certificate_key(const QString &certKey, unsigned rsaBits);
PcRated pc_rate_signature(const QString &name);
PcRated pc_rate_tls_session(const QString &version, const QString &suite, const QString &group,
                            const QString &certKey, unsigned rsaBits, const QString &signedWith);

PcRated pc_rate_ssh_kex(const QString &name);
PcRated pc_rate_ssh_host_key(const QString &name);
PcRated pc_rate_ssh_cipher(const QString &name);
PcRated pc_rate_ssh_mac(const QString &name);
bool    pc_ssh_is_aead(const QString &cipher);

/* One SSH connection, from the KEXINIT lists of both sides. */
struct PcSshResult {
    QString kex, hostKey, cipher[2], mac[2];     /* [0] client to server, [1] server to client */
    bool    firstIsClient = true;
    PcRated rated;
};
/* lists[side][0..5]: the comma separated kex, host key, cipher c2s, cipher s2c, MAC c2s, MAC s2c
 * lists of one side. firstLooksClient decides only when neither side marks itself as client. */
PcSshResult pc_rate_ssh_session(const QString lists[2][6], const QString banners[2], bool firstLooksClient);

#endif
