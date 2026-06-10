// qsnmp/v3message.hpp — public SNMPv3 message type (RFC 3412 + RFC 3414).
//
// V3Message is the Qt-facing, fully-owning envelope: header, USM security
// parameters and ScopedPduData. encode()/decode() do NO cryptography — they
// are exactly what engine discovery needs (noAuthNoPriv probes) and what the
// staged USM processing builds on. Signing, verification, encryption and
// decryption are pure functions in qsnmp/usm.hpp that take explicit keys.
//
// Engine-discovery probe recipe (RFC 3414 §4): a V3Message with msgId set,
// reportable = true, securityLevel = NoAuthNoPriv, every usm field left
// empty/zero, and a plaintext ScopedPdu{empty contextEngineId/contextName,
// GetRequest with a fresh requestId and no varbinds} — encode() and send;
// the authoritative engine answers with a usmStatsUnknownEngineIDs Report
// carrying its engineID.
//
// Policy matches Message: decode is strict BER / lenient semantics,
// validate() reports compliance problems, encode() always validates.
//
// For the protocol flow that drives these primitives — discovery,
// boots/time synchronization, Report handling — see QSnmpSession in
// qsnmp/session.hpp (manager side) and QSnmpAgent in qsnmp/agent.hpp
// (authoritative side).
#pragma once

#include <expected>
#include <optional>
#include <utility>
#include <variant>

#include <QtCore/QByteArray>
#include <QtCore/QByteArrayView>

#include <qsnmp/error.hpp>
#include <qsnmp/message.hpp>
#include <qsnmp/wire_v3.hpp>

namespace qsnmp {

enum class SecurityLevel : quint8 {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
};

// RFC 3414 §2.4 — decoded USM security parameters (owning).
struct UsmParameters {
    QByteArray engineId; // authoritative engine; empty during discovery
    qint32 engineBoots = 0;
    qint32 engineTime = 0;
    QByteArray userName;
    QByteArray authParams; // truncated MAC; managed by usm::encodeSigned/verify
    QByteArray privParams; // salt; managed by usm::encrypt/decrypt helpers

    friend bool operator==(const UsmParameters &, const UsmParameters &) = default;
};

// RFC 3412 §6.8 (owning). The context pair travels INSIDE the encrypted blob
// under authPriv, which is why it lives here and not on V3Message.
struct ScopedPdu {
    QByteArray contextEngineId;
    QByteArray contextName;
    Pdu pdu;

    friend bool operator==(const ScopedPdu &, const ScopedPdu &) = default;
};

struct V3Message {
    qint32 msgId = 0;                                          // 0..2147483647; transport correlation key (peekMsgId)
    qint32 msgMaxSize = 65507;                                 // 484..2147483647
    bool reportable = false;                                   // msgFlags bit 2
    SecurityLevel securityLevel = SecurityLevel::NoAuthNoPriv; // msgFlags bits 0-1
    qint32 securityModel = 3;                                  // 3 = USM
    UsmParameters usm;
    std::variant<ScopedPdu, QByteArray> scopedPduData; // plaintext | encryptedPDU

    [[nodiscard]] bool isEncrypted() const {
        return std::holds_alternative<QByteArray>(scopedPduData);
    }
    [[nodiscard]] const ScopedPdu * scopedPdu() const {
        return std::get_if<ScopedPdu>(&scopedPduData);
    }
    [[nodiscard]] ScopedPdu * scopedPdu() {
        return std::get_if<ScopedPdu>(&scopedPduData);
    }

    // request-id of the inner PDU when it is plaintext (nullopt when
    // encrypted — correlate v3 messages by msgId via peekMsgId instead).
    [[nodiscard]] std::optional<qint32> requestId() const {
        if (const auto * sp = scopedPdu())
            return sp->pdu.requestId;
        return std::nullopt;
    }

    [[nodiscard]] std::optional<Error> validate() const;
    [[nodiscard]] std::expected<QByteArray, Error> encode() const;                        // no crypto
    [[nodiscard]] static std::expected<V3Message, Error> decode(QByteArrayView datagram); // no crypto

    friend bool operator==(const V3Message &, const V3Message &) = default;
};

// --- implementation ---------------------------------------------------------- //

namespace detail {

// detail::pduToWire / detail::pduFromWire (message.hpp) are shared with the
// v1/v2c codec; only the ScopedPDU wrapper conversion is v3-specific.
inline std::expected<ScopedPdu, Error> scopedPduFromWire(const wire::scoped_pdu & w) {
    auto pdu = pduFromWire(w.data);
    if (!pdu)
        return std::unexpected(pdu.error());
    ScopedPdu out;
    out.contextEngineId = toByteArray(w.context_engine_id);
    out.contextName = toByteArray(w.context_name);
    out.pdu = std::move(*pdu);
    return out;
}

inline asn1::bytes view(const QByteArray & b) {
    return asn1::bytes::view(asn1::buffer_view(b));
}

} // namespace detail

inline std::optional<Error> V3Message::validate() const {
    if (msgId < 0)
        return Error::semantic(QStringLiteral("msgID %1 out of range 0..2147483647 (RFC 3412 §6.2)").arg(msgId));
    if (msgMaxSize < 484)
        return Error::semantic(QStringLiteral("msgMaxSize %1 below the RFC 3412 §6.3 minimum of 484").arg(msgMaxSize));
    if (securityModel < 1) // 0 is reserved; any positive model is representable
        return Error::semantic(QStringLiteral("invalid msgSecurityModel %1").arg(securityModel));
    if (usm.engineId.size() > 32)
        return Error::semantic(QStringLiteral("authoritative engine ID exceeds 32 octets (RFC 3411)"));
    if (usm.userName.size() > 32)
        return Error::semantic(QStringLiteral("user name exceeds 32 octets (RFC 3414 §2.4)"));
    if (usm.engineBoots < 0 || usm.engineTime < 0)
        return Error::semantic(QStringLiteral("engineBoots/engineTime must be non-negative (RFC 3414 §2.2)"));
    if (isEncrypted()) {
        if (securityLevel != SecurityLevel::AuthPriv)
            return Error::semantic(QStringLiteral("encrypted ScopedPduData requires the authPriv security level"));
        if (std::get<QByteArray>(scopedPduData).isEmpty())
            return Error::semantic(QStringLiteral("encryptedPDU is empty"));
        return std::nullopt;
    }
    const ScopedPdu & sp = *scopedPdu();
    if (sp.contextEngineId.size() > 32)
        return Error::semantic(QStringLiteral("context engine ID exceeds 32 octets"));
    if (sp.pdu.type == PduType::TrapV1)
        return Error::semantic(QStringLiteral("Trap-PDU is not legal under SNMPv3"));
    // The inner PDU plays by v2c rules (RFC 3416 over v3).
    Message shell{Version::V2c, QByteArray(), sp.pdu};
    return shell.validate();
}

inline std::expected<QByteArray, Error> V3Message::encode() const {
    if (auto err = validate())
        return std::unexpected(*err);

    // USM parameters: their own BER document, nested as an OCTET STRING.
    wire::usm_security_parameters wireUsm{detail::view(usm.engineId),
                                          usm.engineBoots,
                                          usm.engineTime,
                                          detail::view(usm.userName),
                                          detail::view(usm.authParams),
                                          detail::view(usm.privParams)};
    auto usmBytes = wire::encode(wireUsm);
    if (!usmBytes)
        return std::unexpected(Error::ber(usmBytes.error()));

    quint8 flags = 0;
    if (securityLevel != SecurityLevel::NoAuthNoPriv)
        flags |= wire::flag_auth;
    if (securityLevel == SecurityLevel::AuthPriv)
        flags |= wire::flag_priv;
    if (reportable)
        flags |= wire::flag_reportable;
    const std::array<unsigned char, 1> flagsOctet{flags};

    wire::v3_message wm;
    wm.msg_version = wire::version_3;
    wm.msg_global_data = {msgId, msgMaxSize, asn1::bytes::copy(asn1::buffer_view(flagsOctet)), securityModel};
    wm.msg_security_parameters = asn1::bytes::view(*usmBytes);

    if (const auto * sp = scopedPdu()) {
        auto wirePdus = detail::pduToWire(sp->pdu);
        if (!wirePdus)
            return std::unexpected(wirePdus.error());
        wm.msg_data =
            wire::scoped_pdu{detail::view(sp->contextEngineId), detail::view(sp->contextName), std::move(*wirePdus)};
    } else {
        wm.msg_data = detail::view(std::get<QByteArray>(scopedPduData));
    }

    auto encoded = wire::encode(wm);
    if (!encoded)
        return std::unexpected(Error::ber(encoded.error()));
    return QByteArray(reinterpret_cast<const char *>(encoded->data()), static_cast<qsizetype>(encoded->size()));
}

inline std::expected<V3Message, Error> V3Message::decode(QByteArrayView datagram) {
    // Receive-side liberality (DEV-2) applies to v3 wrappers too: BER
    // sender's options are accepted on receive, never emitted.
    auto wm = wire::decode_v3(asn1::buffer_view(datagram));
    if (!wm)
        return std::unexpected(Error::ber(wm.error()));

    V3Message out;
    if (wm->msg_version != wire::version_3)
        return std::unexpected(
            Error::semantic(QStringLiteral("not an SNMPv3 message (version %1)").arg(wm->msg_version)));
    out.msgId = wm->msg_global_data.msg_id;
    out.msgMaxSize = wm->msg_global_data.msg_max_size;

    const auto flagsSpan = wm->msg_global_data.msg_flags.span();
    if (flagsSpan.size() != 1)
        return std::unexpected(Error::semantic(
            QStringLiteral("msgFlags must be exactly 1 octet, got %1 (RFC 3412 §6.2)").arg(flagsSpan.size())));
    const auto flags = std::to_integer<quint8>(flagsSpan[0]);
    const bool auth = (flags & wire::flag_auth) != 0;
    const bool priv = (flags & wire::flag_priv) != 0;
    if (priv && !auth)
        return std::unexpected(
            Error::semantic(QStringLiteral("invalid msgFlags 0x%1: privFlag without authFlag (RFC 3412 §7.2.5)")
                                .arg(flags, 2, 16, QLatin1Char('0'))));
    out.reportable = (flags & wire::flag_reportable) != 0;
    out.securityLevel =
        priv ? SecurityLevel::AuthPriv : (auth ? SecurityLevel::AuthNoPriv : SecurityLevel::NoAuthNoPriv);
    out.securityModel = wm->msg_global_data.msg_security_model;

    // USM parameters: nested BER document inside the OCTET STRING. Only
    // parsed when the model says USM; other models keep an empty struct
    // (their parameters are opaque to this layer).
    if (out.securityModel == 3) {
        auto usm = wire::decode_usm(wm->msg_security_parameters.span());
        if (!usm)
            return std::unexpected(Error::ber(usm.error()));
        out.usm.engineId = detail::toByteArray(usm->msg_authoritative_engine_id);
        out.usm.engineBoots = usm->msg_authoritative_engine_boots;
        out.usm.engineTime = usm->msg_authoritative_engine_time;
        out.usm.userName = detail::toByteArray(usm->msg_user_name);
        out.usm.authParams = detail::toByteArray(usm->msg_authentication_parameters);
        out.usm.privParams = detail::toByteArray(usm->msg_privacy_parameters);
    }

    if (const auto * plain = std::get_if<wire::scoped_pdu>(&wm->msg_data)) {
        auto sp = detail::scopedPduFromWire(*plain);
        if (!sp)
            return std::unexpected(sp.error());
        out.scopedPduData = std::move(*sp);
    } else {
        out.scopedPduData = detail::toByteArray(std::get<asn1::bytes>(wm->msg_data));
    }
    return out;
}

} // namespace qsnmp
