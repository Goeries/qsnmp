// qsnmp/usm.hpp — User-based Security Model primitives (RFC 3414, RFC 3826,
// RFC 7860).
//
// Everything here is a PURE function of (bytes, keys, explicit context
// values) → std::expected — no stored state, no I/O, no time source. The
// engineID cache, boots/time synchronization, user database and salt
// counter live in the flow layer (QSnmpSession's engine state on the
// manager side, the agent engine on the authoritative side).
// Acceptance tests run against tests/data/rfc3414_usm_kats.txt.
//
// Authentication uses Qt crypto only. Privacy needs OpenSSL
// (QSNMP_WITH_PRIVACY); without it the encrypt/decrypt functions return a
// clear error and the rest of this header still works.
//
// Error texts sometimes carry a "(usmStatsXxx)" parenthetical. That is an
// INFORMATIONAL log hint, not a parseable contract — the typed Report-PDU
// mapping comes from actual usmStats varbinds via usmStatFromOid().
#pragma once

#include <cstring>
#include <expected>
#include <optional>
#include <utility>

#include <QtCore/QByteArray>
#include <QtCore/QByteArrayView>
#include <QtCore/QCryptographicHash>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QtEndian>

#include <asn1/asn1.hpp>

#include <qsnmp/crypto.hpp>
#include <qsnmp/error.hpp>
#include <qsnmp/oid.hpp>
#include <qsnmp/v3message.hpp>

namespace qsnmp::usm {

// --- protocols -------------------------------------------------------------- //

enum class AuthProtocol : quint8 {
    None,
    Md5,    // HMAC-MD5-96, RFC 3414 §6
    Sha1,   // HMAC-SHA-96, RFC 3414 §7
    Sha224, // HMAC-128-SHA-224, RFC 7860
    Sha256, // HMAC-192-SHA-256, RFC 7860
    Sha384, // HMAC-256-SHA-384, RFC 7860
    Sha512, // HMAC-384-SHA-512, RFC 7860
};

enum class PrivProtocol : quint8 {
    None,
    Des,    // CBC-DES, RFC 3414 §8 (decode/interop only — obsolete)
    Aes128, // CFB128-AES-128, RFC 3826
};

[[nodiscard]] constexpr qsizetype keyLength(AuthProtocol p) noexcept {
    switch (p) {
    case AuthProtocol::None:
        return 0;
    case AuthProtocol::Md5:
        return 16;
    case AuthProtocol::Sha1:
        return 20;
    case AuthProtocol::Sha224:
        return 28;
    case AuthProtocol::Sha256:
        return 32;
    case AuthProtocol::Sha384:
        return 48;
    case AuthProtocol::Sha512:
        return 64;
    }
    return 0;
}

// Truncated MAC length carried in msgAuthenticationParameters.
[[nodiscard]] constexpr qsizetype macLength(AuthProtocol p) noexcept {
    switch (p) {
    case AuthProtocol::None:
        return 0;
    case AuthProtocol::Md5:
    case AuthProtocol::Sha1:
        return 12;
    case AuthProtocol::Sha224:
        return 16;
    case AuthProtocol::Sha256:
        return 24;
    case AuthProtocol::Sha384:
        return 32;
    case AuthProtocol::Sha512:
        return 48;
    }
    return 0;
}

namespace detail {

inline std::optional<QCryptographicHash::Algorithm> qtAlgorithm(AuthProtocol p) noexcept {
    switch (p) {
    case AuthProtocol::None:
        return std::nullopt;
    case AuthProtocol::Md5:
        return QCryptographicHash::Md5;
    case AuthProtocol::Sha1:
        return QCryptographicHash::Sha1;
    case AuthProtocol::Sha224:
        return QCryptographicHash::Sha224;
    case AuthProtocol::Sha256:
        return QCryptographicHash::Sha256;
    case AuthProtocol::Sha384:
        return QCryptographicHash::Sha384;
    case AuthProtocol::Sha512:
        return QCryptographicHash::Sha512;
    }
    return std::nullopt;
}

} // namespace detail

// --- key derivation (RFC 3414 A.2; SHA-2 per the RFC 7860 method) ------------ //

// Ku: digest of the password repeated/truncated to exactly 1,048,576 octets.
[[nodiscard]] inline QByteArray passwordToKu(QByteArrayView password, AuthProtocol proto) {
    const auto alg = detail::qtAlgorithm(proto);
    if (!alg || password.isEmpty())
        return {};
    QCryptographicHash hash(*alg);
    constexpr qsizetype total = 1048576;
    qsizetype fed = 0;
    while (fed + password.size() <= total) {
        hash.addData(password);
        fed += password.size();
    }
    if (fed < total)
        hash.addData(password.first(total - fed));
    return hash.result();
}

// Kul = H(Ku || engineID || Ku).
[[nodiscard]] inline QByteArray localizeKey(QByteArrayView ku, QByteArrayView engineId, AuthProtocol proto) {
    const auto alg = detail::qtAlgorithm(proto);
    if (!alg || ku.isEmpty())
        return {};
    QCryptographicHash hash(*alg);
    hash.addData(ku);
    hash.addData(engineId);
    hash.addData(ku);
    return hash.result();
}

[[nodiscard]] inline QByteArray localizedKeyFromPassword(QByteArrayView password, QByteArrayView engineId,
                                                         AuthProtocol proto) {
    return localizeKey(passwordToKu(password, proto), engineId, proto);
}

// --- authentication ------------------------------------------------------------ //

// Truncated HMAC over `message`, whose msgAuthenticationParameters field must
// already be zero-filled (RFC 3414 §6.3.1 / RFC 7860 §4.2.1).
[[nodiscard]] inline QByteArray computeMac(QByteArrayView message, QByteArrayView localizedKey, AuthProtocol proto) {
    const auto alg = detail::qtAlgorithm(proto);
    if (!alg || localizedKey.size() != keyLength(proto))
        return {};
    QMessageAuthenticationCode mac(*alg, QByteArray(localizedKey.data(), localizedKey.size()));
    mac.addData(message.data(), message.size()); // Qt 6.4: no QByteArrayView overload yet
    return mac.result().left(macLength(proto));
}

// Constant-time comparison (truncated MACs are still secrets in flight).
[[nodiscard]] inline bool macEqual(QByteArrayView a, QByteArrayView b) noexcept {
    if (a.size() != b.size())
        return false;
    unsigned char acc = 0;
    for (qsizetype i = 0; i < a.size(); ++i)
        acc |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    return acc == 0;
}

namespace detail {

// Locate the VALUE octets of msgAuthenticationParameters inside an encoded
// SNMPv3 message: offset into `datagram` + length. Pure TLV walk, no decode.
inline std::optional<std::pair<qsizetype, qsizetype>> locateAuthParams(QByteArrayView datagram) noexcept {
    constexpr std::uint32_t maxDepth = 16;
    const auto base = asn1::buffer_view(datagram);
    asn1::reader<asn1::ber> outer(base, maxDepth);
    const auto msg = outer.next();
    if (!msg || msg->tag != asn1::tags::sequence || !msg->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> fields(msg->content, maxDepth);
    const auto version = fields.next(); // msgVersion
    if (!version || version->tag != asn1::tags::integer)
        return std::nullopt;
    const auto globalData = fields.next(); // msgGlobalData
    if (!globalData || globalData->tag != asn1::tags::sequence)
        return std::nullopt;
    const auto secParams = fields.next(); // msgSecurityParameters OCTET STRING
    if (!secParams || secParams->tag != asn1::tags::octet_string || secParams->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> usmDoc(secParams->content, maxDepth);
    const auto usmSeq = usmDoc.next(); // UsmSecurityParameters SEQUENCE
    if (!usmSeq || usmSeq->tag != asn1::tags::sequence || !usmSeq->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> usmFields(usmSeq->content, maxDepth);
    for (int skip = 0; skip < 4; ++skip) // engineID, boots, time, userName
        if (!usmFields.next())
            return std::nullopt;
    const auto authParams = usmFields.next();
    if (!authParams || authParams->tag != asn1::tags::octet_string || authParams->constructed)
        return std::nullopt;
    const auto * begin = reinterpret_cast<const char *>(base.data());
    const auto * value = reinterpret_cast<const char *>(authParams->content.data());
    return std::pair<qsizetype, qsizetype>(value - begin, static_cast<qsizetype>(authParams->content.size()));
}

} // namespace detail

// Encode `msg` and authenticate it: the MAC is computed over the message
// with a zero-filled msgAuthenticationParameters of the protocol's length,
// then written into place (RFC 3414 §6.3.1). Digest placement is handled
// here — callers never touch offsets.
//
// Takes the message BY VALUE: callers typically std::move() it in, so
// capture anything needed afterwards (msgId for transport correlation,
// most commonly) BEFORE the move.
[[nodiscard]] inline std::expected<QByteArray, Error> encodeSigned(V3Message msg, QByteArrayView localizedAuthKey,
                                                                   AuthProtocol proto) {
    if (proto == AuthProtocol::None)
        return std::unexpected(Error::semantic(QStringLiteral("encodeSigned requires an auth protocol")));
    if (localizedAuthKey.size() != keyLength(proto))
        return std::unexpected(Error::semantic(QStringLiteral("auth key must be %1 octets for this protocol, got %2")
                                                   .arg(keyLength(proto))
                                                   .arg(localizedAuthKey.size())));
    if (msg.securityLevel == SecurityLevel::NoAuthNoPriv)
        return std::unexpected(
            Error::semantic(QStringLiteral("message security level is noAuthNoPriv; nothing to sign")));

    msg.usm.authParams = QByteArray(macLength(proto), '\0');
    auto encoded = msg.encode();
    if (!encoded)
        return std::unexpected(encoded.error());

    const auto field = detail::locateAuthParams(*encoded);
    if (!field || field->second != macLength(proto))
        return std::unexpected(
            Error::semantic(QStringLiteral("internal: could not locate the authentication parameters field")));
    const QByteArray mac = computeMac(*encoded, localizedAuthKey, proto);
    std::memcpy(encoded->data() + field->first, mac.constData(), static_cast<std::size_t>(mac.size()));
    return std::move(*encoded);
}

// Verify a received message's MAC (RFC 3414 §6.3.2): zero the field in a
// copy, recompute over the ORIGINAL bytes (no re-encode — the sender's BER
// choices are preserved), constant-time compare.
[[nodiscard]] inline std::expected<void, Error> verify(QByteArrayView datagram, QByteArrayView localizedAuthKey,
                                                       AuthProtocol proto) {
    if (proto == AuthProtocol::None)
        return std::unexpected(Error::semantic(QStringLiteral("verify requires an auth protocol")));
    if (localizedAuthKey.size() != keyLength(proto))
        return std::unexpected(Error::semantic(QStringLiteral("auth key must be %1 octets for this protocol, got %2")
                                                   .arg(keyLength(proto))
                                                   .arg(localizedAuthKey.size())));
    const auto field = detail::locateAuthParams(datagram);
    if (!field)
        return std::unexpected(
            Error::semantic(QStringLiteral("no authentication parameters field found (usmStatsWrongDigests)")));
    if (field->second != macLength(proto))
        return std::unexpected(Error::semantic(QStringLiteral("authentication parameters are %1 octets, expected %2 "
                                                              "(usmStatsWrongDigests)")
                                                   .arg(field->second)
                                                   .arg(macLength(proto))));
    QByteArray zeroed(datagram.data(), datagram.size());
    const QByteArray received = zeroed.mid(field->first, field->second);
    std::memset(zeroed.data() + field->first, 0, static_cast<std::size_t>(field->second));
    if (!macEqual(computeMac(zeroed, localizedAuthKey, proto), received))
        return std::unexpected(Error::semantic(QStringLiteral("message authentication failed (usmStatsWrongDigests)")));
    return {};
}

// --- privacy --------------------------------------------------------------------- //
//
// Privacy keys are localized with the user's AUTH protocol (RFC 3414 §8.x /
// RFC 3826 §1.2): every supported auth protocol's Kul meets the privacy key
// requirement — Md5's 16 octets is the minimum and exactly sufficient for
// both CBC-DES (8-octet key + 8-octet pre-IV) and AES-128 (16-octet key);
// longer Kuls (Sha1+) are truncated to the leading octets.

struct EncryptedScopedPdu {
    QByteArray ciphertext; // becomes the encryptedPDU OCTET STRING
    QByteArray privParams; // becomes msgPrivacyParameters (8-octet salt)
};

#if defined(QSNMP_HAS_PRIVACY)

namespace detail {

struct CipherOp {
    const char * name;
    QByteArray key;
    QByteArray iv;
    bool pad8; // CBC-DES: pad plaintext to an 8-octet multiple
};

inline std::expected<QByteArray, Error> runCipher(const CipherOp & op, QByteArrayView input, bool encrypt) {
    OSSL_LIB_CTX * libCtx = qsnmp::crypto::detail::libContext();
    if (libCtx == nullptr)
        return std::unexpected(Error::semantic(QStringLiteral("OpenSSL library context unavailable")));
    EVP_CIPHER * cipher = EVP_CIPHER_fetch(libCtx, op.name, nullptr);
    if (cipher == nullptr)
        return std::unexpected(Error::semantic(
            QStringLiteral("cipher %1 unavailable (see qsnmp::crypto probes)").arg(QLatin1StringView(op.name))));
    struct Guards {
        EVP_CIPHER * cipher;
        EVP_CIPHER_CTX * ctx;
        ~Guards() {
            EVP_CIPHER_CTX_free(ctx);
            EVP_CIPHER_free(cipher);
        }
    } guards{cipher, EVP_CIPHER_CTX_new()};
    if (guards.ctx == nullptr)
        return std::unexpected(Error::semantic(QStringLiteral("EVP context allocation failed")));

    QByteArray padded;
    if (op.pad8 && encrypt && input.size() % 8 != 0) {
        padded = QByteArray(input.data(), input.size());
        padded.append(8 - input.size() % 8, '\0'); // RFC 3414 §8.1.1.3: pad content irrelevant
        input = padded;
    }

    if (EVP_CipherInit_ex2(guards.ctx, cipher, reinterpret_cast<const unsigned char *>(op.key.constData()),
                           reinterpret_cast<const unsigned char *>(op.iv.constData()), encrypt ? 1 : 0, nullptr) != 1)
        return std::unexpected(Error::semantic(QStringLiteral("cipher initialization failed")));
    EVP_CIPHER_CTX_set_padding(guards.ctx, 0); // padding is ours (DES) or absent (CFB)

    QByteArray out(input.size() + 16, Qt::Uninitialized);
    int len1 = 0;
    if (EVP_CipherUpdate(guards.ctx, reinterpret_cast<unsigned char *>(out.data()), &len1,
                         reinterpret_cast<const unsigned char *>(input.data()), static_cast<int>(input.size())) != 1)
        return std::unexpected(Error::semantic(QStringLiteral("cipher update failed")));
    int len2 = 0;
    if (EVP_CipherFinal_ex(guards.ctx, reinterpret_cast<unsigned char *>(out.data()) + len1, &len2) != 1)
        return std::unexpected(Error::semantic(encrypt
                                                   ? QStringLiteral("cipher finalization failed")
                                                   : QStringLiteral("decryption failed (usmStatsDecryptionErrors)")));
    out.truncate(len1 + len2);
    return out;
}

} // namespace detail

// Encrypt an encoded ScopedPDU (RFC 3414 §8 / RFC 3826 §3). The salt counter
// is OWNED by the flow layer's UsmContext (it persists across messages and
// must never repeat under one key); this function CONSUMES the current value
// and increments it on success — pass the live counter, not a copy. IV
// construction happens in here.
[[nodiscard]] inline std::expected<EncryptedScopedPdu, Error>
encryptScopedPdu(QByteArrayView scopedPduBer, QByteArrayView localizedPrivKey, qint32 engineBoots, qint32 engineTime,
                 quint64 & saltCounter, PrivProtocol proto) {
    const quint64 salt = saltCounter;
    if (proto == PrivProtocol::None)
        return std::unexpected(Error::semantic(QStringLiteral("encrypt requires a privacy protocol")));
    if (localizedPrivKey.size() < 16)
        return std::unexpected(
            Error::semantic(QStringLiteral("privacy key must be at least 16 octets, got %1 — localize with an "
                                           "auth protocol whose key is long enough")
                                .arg(localizedPrivKey.size())));

    EncryptedScopedPdu out;
    detail::CipherOp op;
    if (proto == PrivProtocol::Des) {
        // RFC 3414 §8.1.1.1: salt = engineBoots(4,BE) ++ counter(4,BE);
        // IV = pre-IV (Kul[8..15]) XOR salt.
        op = {"DES-CBC", QByteArray(localizedPrivKey.data(), 8), QByteArray(localizedPrivKey.data() + 8, 8), true};
        out.privParams.resize(8);
        qToBigEndian<quint32>(static_cast<quint32>(engineBoots), out.privParams.data());
        qToBigEndian<quint32>(static_cast<quint32>(salt), out.privParams.data() + 4);
        for (int i = 0; i < 8; ++i)
            op.iv[i] = static_cast<char>(op.iv[i] ^ out.privParams[i]);
    } else {
        // RFC 3826 §3.1.2.1: privParams = 64-bit salt;
        // IV = engineBoots(4,BE) ++ engineTime(4,BE) ++ salt(8).
        op = {"AES-128-CFB", QByteArray(localizedPrivKey.data(), 16), QByteArray(16, '\0'), false};
        out.privParams.resize(8);
        qToBigEndian<quint64>(salt, out.privParams.data());
        qToBigEndian<quint32>(static_cast<quint32>(engineBoots), op.iv.data());
        qToBigEndian<quint32>(static_cast<quint32>(engineTime), op.iv.data() + 4);
        std::memcpy(op.iv.data() + 8, out.privParams.constData(), 8);
    }
    auto ciphertext = detail::runCipher(op, scopedPduBer, true);
    if (!ciphertext)
        return std::unexpected(ciphertext.error());
    out.ciphertext = std::move(*ciphertext);
    ++saltCounter; // consumed exactly once per successful encryption
    return out;
}

[[nodiscard]] inline std::expected<QByteArray, Error> decryptScopedPdu(QByteArrayView ciphertext,
                                                                       QByteArrayView localizedPrivKey,
                                                                       qint32 engineBoots, qint32 engineTime,
                                                                       QByteArrayView privParams, PrivProtocol proto) {
    if (proto == PrivProtocol::None)
        return std::unexpected(Error::semantic(QStringLiteral("decrypt requires a privacy protocol")));
    if (localizedPrivKey.size() < 16)
        return std::unexpected(Error::semantic(QStringLiteral("privacy key must be at least 16 octets")));
    if (privParams.size() != 8)
        return std::unexpected(
            Error::semantic(QStringLiteral("privacy parameters must be 8 octets, got %1 (usmStatsDecryptionErrors)")
                                .arg(privParams.size())));

    detail::CipherOp op;
    if (proto == PrivProtocol::Des) {
        if (ciphertext.size() % 8 != 0)
            return std::unexpected(Error::semantic(
                QStringLiteral("DES ciphertext length not a multiple of 8 (usmStatsDecryptionErrors)")));
        op = {"DES-CBC", QByteArray(localizedPrivKey.data(), 8), QByteArray(localizedPrivKey.data() + 8, 8), true};
        for (int i = 0; i < 8; ++i)
            op.iv[i] = static_cast<char>(op.iv[i] ^ privParams[i]);
    } else {
        op = {"AES-128-CFB", QByteArray(localizedPrivKey.data(), 16), QByteArray(16, '\0'), false};
        qToBigEndian<quint32>(static_cast<quint32>(engineBoots), op.iv.data());
        qToBigEndian<quint32>(static_cast<quint32>(engineTime), op.iv.data() + 4);
        std::memcpy(op.iv.data() + 8, privParams.data(), 8);
    }
    return detail::runCipher(op, ciphertext, false);
}

#else // !QSNMP_HAS_PRIVACY

[[nodiscard]] inline std::expected<EncryptedScopedPdu, Error> encryptScopedPdu(QByteArrayView, QByteArrayView, qint32,
                                                                               qint32, quint64 &, PrivProtocol) {
    return std::unexpected(Error::semantic(QStringLiteral(
        "qsnmp was built without SNMPv3 privacy support (QSNMP_WITH_PRIVACY) — authPriv is unavailable")));
}

[[nodiscard]] inline std::expected<QByteArray, Error> decryptScopedPdu(QByteArrayView, QByteArrayView, qint32, qint32,
                                                                       QByteArrayView, PrivProtocol) {
    return std::unexpected(Error::semantic(QStringLiteral(
        "qsnmp was built without SNMPv3 privacy support (QSNMP_WITH_PRIVACY) — authPriv is unavailable")));
}

#endif

// --- message-level privacy helpers (work on V3Message in place) ------------------- //

// Encrypts msg's plaintext ScopedPdu: fills usm.privParams, replaces the
// variant with the encryptedPDU bytes, and — the one mutating side effect
// beyond those — forces msg.securityLevel to AuthPriv (an encrypted payload
// at any other level would be unencodable). Uses msg.usm.engineBoots/
// engineTime for the IV. `saltCounter` is the flow layer's live counter —
// consumed and incremented on success (see encryptScopedPdu).
[[nodiscard]] inline std::expected<void, Error> encryptInMessage(V3Message & msg, QByteArrayView localizedPrivKey,
                                                                 PrivProtocol proto, quint64 & saltCounter) {
    const auto * sp = msg.scopedPdu();
    if (sp == nullptr)
        return std::unexpected(Error::semantic(QStringLiteral("ScopedPduData is already encrypted")));
    // Encode the plaintext ScopedPDU as its own BER document.
    auto pdus = qsnmp::detail::pduToWire(sp->pdu);
    if (!pdus)
        return std::unexpected(pdus.error());
    wire::scoped_pdu wireSp{asn1::bytes::view(asn1::buffer_view(sp->contextEngineId)),
                            asn1::bytes::view(asn1::buffer_view(sp->contextName)), std::move(*pdus)};
    auto ber = wire::encode(wireSp);
    if (!ber)
        return std::unexpected(Error::ber(ber.error()));
    auto enc = encryptScopedPdu(
        QByteArrayView(reinterpret_cast<const char *>(ber->data()), static_cast<qsizetype>(ber->size())),
        localizedPrivKey, msg.usm.engineBoots, msg.usm.engineTime, saltCounter, proto);
    if (!enc)
        return std::unexpected(enc.error());
    msg.usm.privParams = std::move(enc->privParams);
    msg.scopedPduData = std::move(enc->ciphertext);
    msg.securityLevel = SecurityLevel::AuthPriv;
    return {};
}

// Decrypts msg's encryptedPDU back into a plaintext ScopedPdu. Tolerates
// the RFC 3414 §8.1.1.3 trailing pad after the BER document (DES).
[[nodiscard]] inline std::expected<void, Error> decryptInMessage(V3Message & msg, QByteArrayView localizedPrivKey,
                                                                 PrivProtocol proto) {
    const auto * encrypted = std::get_if<QByteArray>(&msg.scopedPduData);
    if (encrypted == nullptr)
        return std::unexpected(Error::semantic(QStringLiteral("ScopedPduData is not encrypted")));
    auto plain = decryptScopedPdu(*encrypted, localizedPrivKey, msg.usm.engineBoots, msg.usm.engineTime,
                                  msg.usm.privParams, proto);
    if (!plain)
        return std::unexpected(plain.error());
    auto partial = asn1::ber_codec::decode_partial<wire::scoped_pdu>(asn1::buffer_view(*plain));
    if (!partial)
        return std::unexpected(Error::ber(partial.error()));
    if (proto != PrivProtocol::Des && !partial->second.empty())
        return std::unexpected(
            Error::semantic(QStringLiteral("trailing bytes after decrypted ScopedPDU (usmStatsDecryptionErrors)")));
    // DES pad is 1..8 octets: senders that always pad (pysnmp) emit a full
    // block even when the plaintext was already aligned (RFC 3414 §8.1.1.2).
    if (partial->second.size() > 8)
        return std::unexpected(
            Error::semantic(QStringLiteral("excess padding after decrypted ScopedPDU (usmStatsDecryptionErrors)")));
    auto sp = qsnmp::detail::scopedPduFromWire(partial->first);
    if (!sp)
        return std::unexpected(sp.error());
    msg.scopedPduData = std::move(*sp);
    return {};
}

// --- usmStats Report mapping (RFC 3414 §5) ------------------------------------------//

enum class UsmStat : quint8 {
    UnsupportedSecLevels, // 1.3.6.1.6.3.15.1.1.1
    NotInTimeWindows,     // .2
    UnknownUserNames,     // .3
    UnknownEngineIds,     // .4
    WrongDigests,         // .5
    DecryptionErrors,     // .6
};

inline const Oid & usmStatsOid(UsmStat s) {
    static const Oid oids[] = {
        Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 1, 0}, Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0},
        Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 3, 0}, Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0},
        Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 5, 0}, Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 6, 0},
    };
    return oids[static_cast<int>(s)];
}

// Recognizes a usmStats OID with or without the trailing .0 instance.
[[nodiscard]] inline std::optional<UsmStat> usmStatFromOid(const Oid & oid) {
    static const Oid prefix{1, 3, 6, 1, 6, 3, 15, 1, 1};
    if (!oid.startsWith(prefix))
        return std::nullopt;
    const qsizetype extra = oid.size() - prefix.size();
    if (extra < 1 || extra > 2 || (extra == 2 && oid[oid.size() - 1] != 0))
        return std::nullopt;
    const quint64 stat = oid[prefix.size()];
    if (stat < 1 || stat > 6)
        return std::nullopt;
    return static_cast<UsmStat>(stat - 1);
}

} // namespace qsnmp::usm
