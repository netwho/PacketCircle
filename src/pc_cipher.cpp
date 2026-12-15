/* pc_cipher.cpp - see pc_cipher.h. */
#include "pc_cipher.h"

#include <algorithm>

void PcRated::add(PcRating r, const QString &w)
{
    if (r == PC_EXCELLENT) return;
    rating = std::max(rating, r);
    for (const PcReason &x : reasons) if (x.why == w) return;
    int at = 0;
    while (at < reasons.size() && reasons[at].rating >= r) at++;   /* worst first */
    reasons.insert(at, PcReason{r, w});
}

void PcRated::merge(const PcRated &other)
{
    for (const PcReason &x : other.reasons) add(x.rating, x.why);
}

QString PcRated::why() const
{
    QStringList l;
    for (const PcReason &x : reasons) l << x.why;
    return l.join(QStringLiteral("; "));
}

const char *pc_rating_label(PcRating r)
{
    static const char *n[] = {"Excellent", "Good", "Weak", "Suspicious"};
    return n[r];
}

QColor pc_rating_color(PcRating r)
{
    static const QRgb c[] = {0x1B7F3A, 0x6B9A1F, 0xD97306, 0xC0392B};
    return QColor::fromRgb(c[r]);
}

const char *pc_rating_meaning(PcRating r)
{
    static const char *m[] = {
        "Current best practice. No known practical way to break it: authenticated encryption, forward secrecy and ample key sizes.",
        "Secure today, but with a reservation: an older construction, a smaller margin, or less independent review. Nothing to fix urgently.",
        "Breakable under realistic conditions: recorded traffic can be decrypted later, or a known attack applies with enough data or a capable attacker. Plan to replace it.",
        "Little or no protection: readable, forgeable or brute-forced with modest means. Treat as unprotected, and ask why it is in use.",
    };
    return m[r];
}

static const char *const P256_WHY = "P-256: no public break, but it is the smallest common NIST curve and the origin of its constants is unexplained.";

static PcRated because(PcRating r, const QString &why)
{
    PcRated x;
    x.add(r, why);
    return x;
}

PcRated pc_rate_tls_suite(const QString &name)
{
    const QString n = name.section(QStringLiteral(" ("), 0, 0).trimmed().toUpper();
    auto has = [&](const char *s) { return n.contains(QLatin1String(s)); };
    auto starts = [&](const char *s) { return n.startsWith(QLatin1String(s)); };
    PcRated r;
    if (has("NULL") || n == QLatin1String("TLS_SHA256_SHA256") || n == QLatin1String("TLS_SHA384_SHA384"))
        r.add(PC_SUSPICIOUS, QStringLiteral("No encryption: the content can be read directly from the capture."));
    if (has("ANON"))
        r.add(PC_SUSPICIOUS, QStringLiteral("No server authentication: anyone in the path can impersonate the server and read everything."));
    if (has("EXPORT") || has("DES40"))
        r.add(PC_SUSPICIOUS, QStringLiteral("Export-grade keys of 40 to 56 bits: brute-forced in hours or less (FREAK, Logjam)."));
    if (has("RC4"))
        r.add(PC_SUSPICIOUS, QStringLiteral("RC4 has keystream biases that reveal plaintext; prohibited by RFC 7465."));
    if (has("RC2"))
        r.add(PC_SUSPICIOUS, QStringLiteral("RC2 is obsolete and was mostly used with 40-bit keys."));
    if ((has("_DES_") || has("_DES64") || has("DES_64")) && !has("3DES") && !has("EDE"))
        r.add(PC_SUSPICIOUS, QStringLiteral("Single DES: a 56-bit key is brute-forced within a day."));
    if (starts("SSL_CK_"))
        r.add(PC_SUSPICIOUS, QStringLiteral("SSL 2.0 cipher: the protocol is broken (DROWN) and can expose other sessions using the same key."));
    if (has("FORTEZZA"))
        r.add(PC_SUSPICIOUS, QStringLiteral("Fortezza / Skipjack: 80-bit keys, escrow design, long withdrawn."));
    if (has("3DES") || has("EDE3"))
        r.add(PC_WEAK, QStringLiteral("3DES works on 64-bit blocks: long sessions leak plaintext (SWEET32); deprecated by NIST."));
    if (has("IDEA"))
        r.add(PC_WEAK, QStringLiteral("IDEA works on 64-bit blocks, so long sessions leak plaintext (SWEET32)."));
    if (has("MAGMA") || has("28147"))
        r.add(PC_WEAK, QStringLiteral("GOST 28147 / Magma works on 64-bit blocks, so long sessions leak plaintext."));
    if (n.endsWith(QLatin1String("_MD5")))
        r.add(PC_WEAK, QStringLiteral("MD5-based integrity check: MD5 is broken."));
    if (has("SM1_"))
        r.add(PC_WEAK, QStringLiteral("SM1 is an unpublished cipher that cannot be independently reviewed."));

    const bool ephemeral = has("DHE") || has("ECCPWD") || has("ECJPAKE") || has("SRP_") || has("IBSDH");
    const bool tls13 = !has("_WITH_") && starts("TLS_") && !has("FALLBACK");
    if (!ephemeral && !tls13) {
        if (starts("TLS_RSA_") || starts("SSL_RSA_") || starts("RSA_"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy (static RSA): whoever later obtains the server key can decrypt recorded traffic; also exposed to Bleichenbacher / ROBOT attacks."));
        else if (starts("TLS_DH_") || starts("TLS_ECDH_"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy (fixed Diffie-Hellman key): the server key decrypts recorded traffic."));
        else if (starts("TLS_PSK_"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy: the pre-shared key decrypts recorded traffic, and a guessable key can be attacked offline."));
        else if (starts("TLS_KRB5_"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy (Kerberos session key), and a guessable password can be attacked offline."));
        else if (starts("TLS_GOST"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy in this GOST key exchange."));
        else if (starts("ECC_") || starts("IBC_"))
            r.add(PC_WEAK, QStringLiteral("No forward secrecy: the server's long-term key decrypts recorded traffic."));
    }

    if (has("CBC")) {
        r.add(PC_GOOD, QStringLiteral("CBC with a separate MAC: padding-oracle attacks (Lucky13) threaten careless implementations."));
        if (n.endsWith(QLatin1String("_SHA")))
            r.add(PC_GOOD, QStringLiteral("HMAC-SHA-1: still sound as a MAC, but SHA-1 is being retired."));
    }
    if (has("CCM_8") || has("MGM_S"))
        r.add(PC_GOOD, QStringLiteral("Short 8-byte authentication tag: forgeries are easier than with 16 bytes."));
    if (has("SM4") || has("KUZNYECHIK") || has("SEED"))
        r.add(PC_GOOD, QStringLiteral("National cipher (SM4, Kuznyechik, SEED): no practical break, but far less independent analysis than AES or ChaCha20."));
    if (has("SALSA20"))
        r.add(PC_GOOD, QStringLiteral("Salsa20 suites were never standardised."));
    return r;
}

PcRated pc_rate_tls_version(const QString &v)
{
    if (v.contains(QLatin1String("SSL 2"))) return because(PC_SUSPICIOUS, QStringLiteral("SSL 2.0 is broken (DROWN): handshake and data can be attacked."));
    if (v.contains(QLatin1String("SSL 3"))) return because(PC_SUSPICIOUS, QStringLiteral("SSL 3.0 is broken (POODLE): plaintext can be recovered."));
    if (v.contains(QLatin1String("TLS 1.0"))) return because(PC_WEAK, QStringLiteral("TLS 1.0 is deprecated (RFC 8996): predictable IVs (BEAST) and SHA-1 / MD5 handshake signatures."));
    if (v.contains(QLatin1String("TLS 1.1"))) return because(PC_WEAK, QStringLiteral("TLS 1.1 is deprecated (RFC 8996): SHA-1 / MD5 handshake signatures and no modern ciphers."));
    return PcRated();
}

static bool nameIsP256(const QString &l)
{
    /* a bare "p256" inside a longer name is another curve: secp256k1, brainpoolP256r1 */
    return l == QLatin1String("p256") || l.contains(QLatin1String("secp256r1")) ||
           l.contains(QLatin1String("prime256v1")) || l.contains(QLatin1String("p-256"));
}

PcRated pc_rate_tls_group(const QString &group)
{
    const QString l = group.section(QStringLiteral(" ("), 0, 0).trimmed().toLower();
    auto has = [&](const char *s) { return l.contains(QLatin1String(s)); };
    auto is = [&](const char *s) { return l == QLatin1String(s); };
    /* a post-quantum hybrid stays safe if either half holds */
    if (has("mlkem") || has("kyber")) {
        if (has("draft")) return because(PC_GOOD, QStringLiteral("Pre-standard Kyber draft group."));
        if (l.startsWith(QLatin1String("mlkem"))) return because(PC_GOOD, QStringLiteral("Post-quantum only (no classical half): the algorithm is young."));
        return PcRated();
    }
    if (nameIsP256(l)) return because(PC_GOOD, QString::fromLatin1(P256_WHY));
    if (is("ffdhe2048")) return because(PC_GOOD, QStringLiteral("2048-bit finite-field Diffie-Hellman: adequate, without much margin."));
    if (is("brainpoolp256r1") || is("secp256k1")) return because(PC_GOOD, QStringLiteral("256-bit curve outside the usual TLS choices: sound, but rarely used and less exercised."));
    if (is("secp224r1")) return because(PC_GOOD, QStringLiteral("224-bit curve: about 112-bit security, below current recommendations."));
    if (is("secp192r1")) return because(PC_WEAK, QStringLiteral("192-bit curve: about 96-bit security."));
    if (has("160") || has("163")) return because(PC_SUSPICIOUS, QStringLiteral("Curve of about 80-bit security."));
    return PcRated();
}

PcRated pc_rate_certificate_key(const QString &certKey, unsigned rsaBits)
{
    if (certKey.startsWith(QLatin1String("RSA"))) {
        if (!rsaBits) return PcRated();
        if (rsaBits < 1024) return because(PC_SUSPICIOUS, QStringLiteral("RSA key of %1 bits can be factored with modest means.").arg(rsaBits));
        if (rsaBits < 2048) return because(PC_WEAK, QStringLiteral("RSA key of %1 bits: within reach of a well-funded attacker.").arg(rsaBits));
        if (rsaBits < 3072) return because(PC_GOOD, QStringLiteral("RSA %1: fine today; NIST plans to move on after 2030.").arg(rsaBits));
        return PcRated();
    }
    if (certKey.startsWith(QLatin1String("DSA"), Qt::CaseInsensitive)) return because(PC_WEAK, QStringLiteral("DSA certificate key: obsolete, usually 1024 bits."));
    if (certKey.startsWith(QLatin1String("EC "))) return pc_rate_tls_group(certKey.mid(3));
    return PcRated();
}

PcRated pc_rate_signature(const QString &s)
{
    const QString l = s.toLower();
    if (l.contains(QLatin1String("md5")) || l.contains(QLatin1String("md2"))) return because(PC_SUSPICIOUS, QStringLiteral("MD5 signature: certificates can be forged."));
    if (l.contains(QLatin1String("sha1"))) return because(PC_WEAK, QStringLiteral("SHA-1 signature: collisions are practical, so signatures can be forged at a cost."));
    if (l.startsWith(QLatin1String("dsa"))) return because(PC_WEAK, QStringLiteral("DSA signature: obsolete."));
    return PcRated();
}

PcRated pc_rate_tls_session(const QString &version, const QString &suite, const QString &group,
                            const QString &certKey, unsigned rsaBits, const QString &signedWith)
{
    PcRated r = pc_rate_tls_version(version);
    if (!suite.isEmpty()) r.merge(pc_rate_tls_suite(suite));
    if (!group.isEmpty()) r.merge(pc_rate_tls_group(group));
    if (!certKey.isEmpty()) r.merge(pc_rate_certificate_key(certKey, rsaBits));
    if (!signedWith.isEmpty()) r.merge(pc_rate_signature(signedWith));
    return r;
}

PcRated pc_rate_ssh_kex(const QString &name)
{
    const QString n = name.startsWith(QLatin1String("gss-")) ? name.mid(4) : name;
    auto has = [&](const char *s) { return n.contains(QLatin1String(s)); };
    if (has("mlkem") || has("sntrup")) return PcRated();
    if (n == QLatin1String("none")) return because(PC_SUSPICIOUS, QStringLiteral("No key exchange."));
    if (has("group1-")) return because(PC_SUSPICIOUS, QStringLiteral("1024-bit Diffie-Hellman group: within reach of well-funded attackers (Logjam)."));
    if (has("rsa1024")) return because(PC_SUSPICIOUS, QStringLiteral("1024-bit RSA key transport with SHA-1."));
    if (has("rsa2048")) return because(PC_WEAK, QStringLiteral("RSA key transport: no forward secrecy."));
    if (has("sha1")) return because(PC_WEAK, QStringLiteral("Key exchange hashed with SHA-1."));
    if (has("nistp256")) return because(PC_GOOD, QString::fromLatin1(P256_WHY));
    if (has("group14-")) return because(PC_GOOD, QStringLiteral("2048-bit Diffie-Hellman group: adequate, without much margin."));
    if (has("group-exchange")) return because(PC_GOOD, QStringLiteral("Group chosen at run time; its size is not rated here."));
    return PcRated();
}

PcRated pc_rate_ssh_host_key(const QString &name)
{
    auto has = [&](const char *s) { return name.contains(QLatin1String(s)); };
    if (name == QLatin1String("null") || name == QLatin1String("none")) return because(PC_SUSPICIOUS, QStringLiteral("The server is not authenticated by a host key."));
    if (has("ssh-dss") || has("sign-dss")) return because(PC_WEAK, QStringLiteral("DSA host key: 1024 bits with SHA-1; removed from OpenSSH."));
    if (has("rsa-sha2")) return because(PC_GOOD, QStringLiteral("RSA host key: strength depends on its size, which is not rated here."));
    if (has("ssh-rsa") || has("sign-rsa") || has("pgp-")) return because(PC_WEAK, QStringLiteral("RSA host signature with SHA-1: forgeable at a cost; disabled by default since OpenSSH 8.8."));
    if (has("nistp256")) return because(PC_GOOD, QString::fromLatin1(P256_WHY));
    return PcRated();
}

bool pc_ssh_is_aead(const QString &c)
{
    return c.contains(QLatin1String("gcm")) || c.contains(QLatin1String("GCM")) || c.contains(QLatin1String("chacha20"));
}

PcRated pc_rate_ssh_cipher(const QString &name)
{
    auto has = [&](const char *s) { return name.contains(QLatin1String(s)); };
    if (name == QLatin1String("none")) return because(PC_SUSPICIOUS, QStringLiteral("No encryption: the session is readable in the capture."));
    if (has("arcfour")) return because(PC_SUSPICIOUS, QStringLiteral("arcfour is RC4, whose keystream biases reveal plaintext."));
    if (name.startsWith(QLatin1String("des-"))) return because(PC_SUSPICIOUS, QStringLiteral("Single DES: a 56-bit key is brute-forced within a day."));
    if (has("3des") || has("blowfish") || has("cast128") || has("idea")) return because(PC_WEAK, QStringLiteral("64-bit block cipher: long sessions leak plaintext (SWEET32)."));
    if (has("-cbc")) return because(PC_WEAK, QStringLiteral("CBC mode in SSH is open to plaintext-recovery attacks; disabled by default in OpenSSH."));
    return PcRated();
}

PcRated pc_rate_ssh_mac(const QString &name)
{
    auto has = [&](const char *s) { return name.contains(QLatin1String(s)); };
    if (name == QLatin1String("none")) return because(PC_SUSPICIOUS, QStringLiteral("No integrity check: the traffic can be modified unnoticed."));
    if (has("md5")) return because(PC_WEAK, QStringLiteral("MD5-based MAC: MD5 is broken."));
    if (has("-96")) return because(PC_WEAK, QStringLiteral("MAC truncated to 96 bits."));
    if (has("sha1")) return because(PC_GOOD, QStringLiteral("HMAC-SHA-1: still sound as a MAC, but SHA-1 is being retired."));
    if (has("umac-64")) return because(PC_GOOD, QStringLiteral("64-bit authentication tag."));
    if (has("ripemd")) return because(PC_GOOD, QStringLiteral("RIPEMD-160 MAC: dated and rarely reviewed."));
    return PcRated();
}

PcSshResult pc_rate_ssh_session(const QString lists[2][6], const QString banners[2], bool firstLooksClient)
{
    PcSshResult s;
    auto marksClient = [&](int side) {
        for (const QString &x : lists[side][0].split(QLatin1Char(','), Qt::SkipEmptyParts))
            if (x == QLatin1String("ext-info-c") || x.startsWith(QLatin1String("kex-strict-c"))) return true;
        return false;
    };
    s.firstIsClient = marksClient(0) || (!marksClient(1) && firstLooksClient);
    const int c = s.firstIsClient ? 0 : 1, v = 1 - c;
    /* the first of the client's choices the server also offers (RFC 4253 7.1) */
    auto pick = [&](int k) {
        const QStringList server = lists[v][k].split(QLatin1Char(','), Qt::SkipEmptyParts);
        for (const QString &x : lists[c][k].split(QLatin1Char(','), Qt::SkipEmptyParts))
            if (!x.startsWith(QLatin1String("ext-info-")) && !x.startsWith(QLatin1String("kex-strict-")) && server.contains(x))
                return x;
        return QStringLiteral("-");
    };
    s.kex = pick(0);
    s.hostKey = pick(1);
    for (int d = 0; d < 2; d++) { s.cipher[d] = pick(2 + d); s.mac[d] = pick(4 + d); }
    const bool strict = lists[c][0].contains(QLatin1String("kex-strict-c")) && lists[v][0].contains(QLatin1String("kex-strict-s"));
    for (int side = 0; side < 2; side++)
        if (banners[side].startsWith(QLatin1String("SSH-1.")) && !banners[side].startsWith(QLatin1String("SSH-1.99"))) {
            s.rated.add(PC_SUSPICIOUS, QStringLiteral("SSH protocol 1 is broken."));
            return s;
        }
    s.rated = pc_rate_ssh_kex(s.kex);
    s.rated.merge(pc_rate_ssh_host_key(s.hostKey));
    for (int d = 0; d < 2; d++) {
        s.rated.merge(pc_rate_ssh_cipher(s.cipher[d]));
        if (!pc_ssh_is_aead(s.cipher[d])) s.rated.merge(pc_rate_ssh_mac(s.mac[d]));
        if (!strict && (s.cipher[d].contains(QLatin1String("chacha20")) ||
                        (s.cipher[d].contains(QLatin1String("-cbc")) && s.mac[d].contains(QLatin1String("-etm")))))
            s.rated.add(PC_WEAK, QStringLiteral("Open to the Terrapin attack (CVE-2023-48795): an attacker in the path can strip messages at the start of the session."));
    }
    return s;
}
