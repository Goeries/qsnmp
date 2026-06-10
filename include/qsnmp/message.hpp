// qsnmp/message.hpp — public SNMP message layer (v1 + v2c).
//
// Fully-owning Qt-facing types: VarBind, Pdu, TrapPduV1 and Message, plus
// the protocol enums. Message::decode() deep-copies everything out of the
// datagram (the buffer may be freed immediately afterwards).
//
// Policy: decode() is strict about BER but lenient about SNMP semantics —
// real-world agents put Counter64 in v1 messages and worse, and refusing the
// datagram would hurt interop. validate() performs the semantic checks
// (version/PDU/value compatibility); encode() always validates, so qsnmp
// never emits a non-compliant packet. Receivers decide per RFC how to react
// to validate() failures.
#pragma once

#include <array>
#include <expected>
#include <limits>
#include <optional>
#include <utility>
#include <variant>
#include <vector>

#include <QtCore/QByteArray>
#include <QtCore/QByteArrayView>
#include <QtCore/QList>
#include <QtNetwork/QHostAddress>

#include <qsnmp/error.hpp>
#include <qsnmp/oid.hpp>
#include <qsnmp/value.hpp>
#include <qsnmp/wire.hpp>

namespace qsnmp {

// --- protocol enums ------------------------------------------------------- //

enum class Version : qint32 {
    V1 = 0,  // RFC 1157
    V2c = 1, // RFC 1901
    V3 = 3,  // RFC 3412 (V3Message carries it; community-based Message rejects it)
};

// CLI-friendly version parsing: "1"→V1, "2c"→V2c, "3"→V3, case-insensitive,
// optional leading "v" / "snmpv" ("v2c", "SNMPv3"). nullopt for anything else.
[[nodiscard]] inline std::optional<Version> versionFromString(QStringView s) {
    QString norm = s.trimmed().toString().toLower();
    if (norm.startsWith(QStringLiteral("snmp")))
        norm = norm.mid(4);
    if (norm.startsWith(u'v'))
        norm = norm.mid(1);
    if (norm == QStringLiteral("1"))
        return Version::V1;
    if (norm == QStringLiteral("2c"))
        return Version::V2c;
    if (norm == QStringLiteral("3"))
        return Version::V3;
    return std::nullopt;
}

// Context tag of the PDU CHOICE alternative.
enum class PduType : quint8 {
    GetRequest = 0,
    GetNextRequest = 1,
    Response = 2,
    SetRequest = 3,
    TrapV1 = 4, // v1 only, distinct structure (TrapPduV1)
    GetBulkRequest = 5,
    InformRequest = 6,
    TrapV2 = 7,
    Report = 8,
};

// RFC 3416 §3 (values 0..5 are the only ones valid in SNMPv1, RFC 1157 §4.1.1).
enum class ErrorStatus : qint32 {
    NoError = 0,
    TooBig = 1,
    NoSuchName = 2,
    BadValue = 3,
    ReadOnly = 4,
    GenErr = 5,
    NoAccess = 6,
    WrongType = 7,
    WrongLength = 8,
    WrongEncoding = 9,
    WrongValue = 10,
    NoCreation = 11,
    InconsistentValue = 12,
    ResourceUnavailable = 13,
    CommitFailed = 14,
    UndoFailed = 15,
    AuthorizationError = 16,
    NotWritable = 17,
    InconsistentName = 18,
};

// RFC 1157 §4.1.6 generic-trap.
enum class GenericTrap : qint32 {
    ColdStart = 0,
    WarmStart = 1,
    LinkDown = 2,
    LinkUp = 3,
    AuthenticationFailure = 4,
    EgpNeighborLoss = 5,
    EnterpriseSpecific = 6,
};

// --- VarBind ----------------------------------------------------------------//

struct VarBind {
    Oid oid;
    Value value;

    friend bool operator==(const VarBind &, const VarBind &) = default;
};

// --- PDUs --------------------------------------------------------------------//

// Every PDU except the v1 Trap. For GetBulkRequest the wire positions of
// error-status / error-index carry non-repeaters / max-repetitions instead
// (RFC 3416 §3); they are separate fields here and the codec picks by type.
struct Pdu {
    PduType type = PduType::GetRequest;
    qint32 requestId = 0;
    ErrorStatus errorStatus = ErrorStatus::NoError; // all but GetBulkRequest
    qint32 errorIndex = 0;                          // all but GetBulkRequest
    qint32 nonRepeaters = 0;                        // GetBulkRequest only
    qint32 maxRepetitions = 0;                      // GetBulkRequest only
    QList<VarBind> varbinds;

    friend bool operator==(const Pdu &, const Pdu &) = default;
};

// SNMPv1 Trap-PDU (RFC 1157 §4.1.6).
struct TrapPduV1 {
    Oid enterprise;
    QHostAddress agentAddr; // IPv4
    GenericTrap genericTrap = GenericTrap::ColdStart;
    qint32 specificTrap = 0;
    quint32 timeStamp = 0; // TimeTicks
    QList<VarBind> varbinds;

    friend bool operator==(const TrapPduV1 &, const TrapPduV1 &) = default;
};

// --- Message --------------------------------------------------------------------//

struct Message {
    Version version = Version::V2c;
    QByteArray community;
    std::variant<Pdu, TrapPduV1> pdu;

    [[nodiscard]] PduType pduType() const {
        if (const auto * p = std::get_if<Pdu>(&pdu))
            return p->type;
        return PduType::TrapV1;
    }

    // request-id for correlation; empty for the v1 Trap-PDU, which has none.
    [[nodiscard]] std::optional<qint32> requestId() const {
        if (const auto * p = std::get_if<Pdu>(&pdu))
            return p->requestId;
        return std::nullopt;
    }

    // Semantic compliance check; std::nullopt means the message is valid.
    [[nodiscard]] std::optional<Error> validate() const;

    // Validates, then serializes. The result is a complete BER SNMP message.
    [[nodiscard]] std::expected<QByteArray, Error> encode() const;

    // Strict-BER, semantics-lenient decode; deep-copies out of `datagram`.
    [[nodiscard]] static std::expected<Message, Error> decode(QByteArrayView datagram);

    // Conversion from an already-decoded wire message (deep copy).
    [[nodiscard]] static std::expected<Message, Error> fromWire(const wire::message & wm);

    friend bool operator==(const Message &, const Message &) = default;
};

// --- implementation ----------------------------------------------------------------//

namespace detail {

inline std::optional<Error> validateVarBinds(const QList<VarBind> & varbinds, Version version, bool inResponse) {
    for (qsizetype i = 0; i < varbinds.size(); ++i) {
        const VarBind & vb = varbinds[i];
        if (!vb.oid.isValid())
            return Error::semantic(QStringLiteral("varbind %1: invalid OID \"%2\"").arg(i).arg(vb.oid.toString()));
        if (!vb.oid.withinSmiLimits()) // RB-6: RFC 3416 §4.1 ObjectName limits
            return Error::semantic(QStringLiteral("varbind %1: OID exceeds the SMI limits of 128 sub-identifiers "
                                                  "of at most 2^32-1 (RFC 3416 §4.1)")
                                       .arg(i));
        if (version == Version::V1 && vb.value.type() == Value::Type::Counter64)
            return Error::semantic(QStringLiteral("varbind %1: Counter64 is not allowed in SNMPv1").arg(i));
        if (vb.value.isException()) {
            if (version == Version::V1)
                return Error::semantic(QStringLiteral("varbind %1: v2c exception value in an SNMPv1 message").arg(i));
            if (!inResponse)
                return Error::semantic(QStringLiteral("varbind %1: exception values only appear in Response-PDUs "
                                                      "(RFC 3416 §4.2.1)")
                                           .arg(i));
        }
        if (vb.value.type() == Value::Type::IpAddress) {
            bool isV4 = false;
            vb.value.ipAddress()->toIPv4Address(&isV4);
            if (!isV4)
                return Error::semantic(QStringLiteral("varbind %1: IpAddress value is not IPv4").arg(i));
        }
    }
    return std::nullopt;
}

inline std::vector<wire::var_bind> varBindsToWire(const QList<VarBind> & varbinds) {
    std::vector<wire::var_bind> out;
    out.reserve(static_cast<std::size_t>(varbinds.size()));
    for (const VarBind & vb : varbinds)
        out.push_back(wire::var_bind{vb.oid.toWire(), vb.value.toWire()});
    return out;
}

inline std::expected<QList<VarBind>, Error> varBindsFromWire(const std::vector<wire::var_bind> & bindings) {
    QList<VarBind> out;
    out.reserve(static_cast<qsizetype>(bindings.size()));
    for (const wire::var_bind & vb : bindings) {
        auto value = Value::fromWire(vb.v);
        if (!value)
            return std::unexpected(value.error());
        out.push_back(VarBind{Oid::fromWire(vb.name), std::move(*value)});
    }
    return out;
}

// Pdu -> wire pdus CHOICE (TrapV1 has its own structure and is not handled
// here; GetBulk maps to bulk_pdu). Shared by Message::encode and the v3
// ScopedPDU encoder.
inline std::expected<wire::pdus, Error> pduToWire(const Pdu & p) {
    if (p.type == PduType::GetBulkRequest)
        return wire::pdus{asn1::implicit<5, wire::bulk_pdu>{
            {p.requestId, p.nonRepeaters, p.maxRepetitions, varBindsToWire(p.varbinds)}}};
    wire::pdu wp{p.requestId, static_cast<qint32>(p.errorStatus), p.errorIndex, varBindsToWire(p.varbinds)};
    switch (p.type) {
    case PduType::GetRequest:
        return wire::pdus{asn1::implicit<0, wire::pdu>{std::move(wp)}};
    case PduType::GetNextRequest:
        return wire::pdus{asn1::implicit<1, wire::pdu>{std::move(wp)}};
    case PduType::Response:
        return wire::pdus{asn1::implicit<2, wire::pdu>{std::move(wp)}};
    case PduType::SetRequest:
        return wire::pdus{asn1::implicit<3, wire::pdu>{std::move(wp)}};
    case PduType::InformRequest:
        return wire::pdus{asn1::implicit<6, wire::pdu>{std::move(wp)}};
    case PduType::TrapV2:
        return wire::pdus{asn1::implicit<7, wire::pdu>{std::move(wp)}};
    case PduType::Report:
        return wire::pdus{asn1::implicit<8, wire::pdu>{std::move(wp)}};
    case PduType::TrapV1:
    case PduType::GetBulkRequest:
        break;
    }
    return std::unexpected(
        Error::semantic(QStringLiteral("PDU type %1 has no plain-PDU wire form").arg(static_cast<int>(p.type))));
}

// wire pdus CHOICE -> Pdu (deep copy). The v1 Trap alternative is rejected;
// callers that accept it (Message::fromWire) handle [4] before calling this.
inline std::expected<Pdu, Error> pduFromWire(const wire::pdus & data) {
    using R = std::expected<Pdu, Error>;
    return std::visit(overloaded{
                          [](const asn1::implicit<4, wire::trap_pdu> &) -> R {
                              return std::unexpected(
                                  Error::semantic(QStringLiteral("v1 Trap-PDU has no plain-PDU form")));
                          },
                          [](const asn1::implicit<5, wire::bulk_pdu> & tagged) -> R {
                              auto varbinds = varBindsFromWire(tagged.value.bindings);
                              if (!varbinds)
                                  return std::unexpected(varbinds.error());
                              Pdu p;
                              p.type = PduType::GetBulkRequest;
                              p.requestId = tagged.value.request_id;
                              p.nonRepeaters = tagged.value.non_repeaters;
                              p.maxRepetitions = tagged.value.max_repetitions;
                              p.varbinds = std::move(*varbinds);
                              return p;
                          },
                          []<std::uint32_t N>(const asn1::implicit<N, wire::pdu> & tagged) -> R {
                              auto varbinds = varBindsFromWire(tagged.value.bindings);
                              if (!varbinds)
                                  return std::unexpected(varbinds.error());
                              Pdu p;
                              p.type = static_cast<PduType>(N);
                              p.requestId = tagged.value.request_id;
                              p.errorStatus = static_cast<ErrorStatus>(tagged.value.error_status);
                              p.errorIndex = tagged.value.error_index;
                              p.varbinds = std::move(*varbinds);
                              return p;
                          },
                      },
                      data);
}

} // namespace detail

inline std::optional<Error> Message::validate() const {
    if (version != Version::V1 && version != Version::V2c)
        return Error::semantic(QStringLiteral("unsupported version %1").arg(static_cast<qint32>(version)));

    if (const auto * p = std::get_if<Pdu>(&pdu)) {
        if (p->type == PduType::TrapV1)
            return Error::semantic(QStringLiteral("PduType::TrapV1 requires the TrapPduV1 structure"));
        if (version == Version::V1 && (p->type == PduType::GetBulkRequest || p->type == PduType::InformRequest ||
                                       p->type == PduType::TrapV2 || p->type == PduType::Report))
            return Error::semantic(
                QStringLiteral("PDU type %1 requires SNMPv2c (RFC 3416)").arg(static_cast<int>(p->type)));

        if (p->type == PduType::GetBulkRequest) {
            // BulkPDU fields are INTEGER (0..max-bindings), RFC 3416 §3.
            if (p->nonRepeaters < 0 || p->maxRepetitions < 0)
                return Error::semantic(QStringLiteral("GetBulk non-repeaters/max-repetitions must be non-negative"));
        } else {
            const auto status = static_cast<qint32>(p->errorStatus);
            const qint32 maxStatus = version == Version::V1 ? 5 : 18;
            if (status < 0 || status > maxStatus)
                return Error::semantic(QStringLiteral("error-status %1 out of range for %2")
                                           .arg(status)
                                           .arg(version == Version::V1 ? QStringLiteral("SNMPv1 (RFC 1157)")
                                                                       : QStringLiteral("SNMPv2c (RFC 3416)")));
            if (p->errorIndex < 0 || p->errorIndex > p->varbinds.size())
                return Error::semantic(QStringLiteral("error-index %1 out of range 0..%2 (RFC 3416 §3)")
                                           .arg(p->errorIndex)
                                           .arg(p->varbinds.size()));
        }
        return detail::validateVarBinds(p->varbinds, version, p->type == PduType::Response);
    }

    const auto & trap = std::get<TrapPduV1>(pdu);
    if (version != Version::V1)
        return Error::semantic(QStringLiteral("Trap-PDU is SNMPv1-only (RFC 1157 §4.1.6); use TrapV2 in v2c"));
    if (!trap.enterprise.isValid())
        return Error::semantic(QStringLiteral("trap enterprise OID is invalid"));
    {
        bool isV4 = false;
        trap.agentAddr.toIPv4Address(&isV4);
        if (!isV4)
            return Error::semantic(QStringLiteral("trap agent-addr is not IPv4"));
    }
    const auto generic = static_cast<qint32>(trap.genericTrap);
    if (generic < 0 || generic > 6)
        return Error::semantic(QStringLiteral("generic-trap %1 out of range 0..6").arg(generic));
    return detail::validateVarBinds(trap.varbinds, version, false);
}

inline std::expected<QByteArray, Error> Message::encode() const {
    if (auto err = validate())
        return std::unexpected(*err);

    wire::message wm;
    wm.version = static_cast<qint32>(version);
    wm.community = asn1::bytes::view(asn1::buffer_view(community));

    if (const auto * p = std::get_if<Pdu>(&pdu)) {
        auto data = detail::pduToWire(*p);
        if (!data)
            return std::unexpected(data.error()); // TrapV1-typed Pdu: excluded by validate()
        wm.data = std::move(*data);
    } else {
        const auto & trap = std::get<TrapPduV1>(pdu);
        const quint32 v4 = trap.agentAddr.toIPv4Address();
        const std::array<unsigned char, 4> addr{static_cast<unsigned char>(v4 >> 24),
                                                static_cast<unsigned char>(v4 >> 16),
                                                static_cast<unsigned char>(v4 >> 8), static_cast<unsigned char>(v4)};
        wm.data = asn1::implicit<4, wire::trap_pdu>{
            {trap.enterprise.toWire(), wire::ip_address{asn1::bytes::copy(asn1::buffer_view(addr))},
             static_cast<qint32>(trap.genericTrap), trap.specificTrap, wire::time_ticks{trap.timeStamp},
             detail::varBindsToWire(trap.varbinds)}};
    }

    auto encoded = wire::encode(wm);
    if (!encoded)
        return std::unexpected(Error::ber(encoded.error()));
    return QByteArray(reinterpret_cast<const char *>(encoded->data()), static_cast<qsizetype>(encoded->size()));
}

inline std::expected<Message, Error> Message::fromWire(const wire::message & wm) {
    Message out;
    if (wm.version != wire::version_1 && wm.version != wire::version_2c)
        return std::unexpected(Error::semantic(QStringLiteral("unsupported SNMP version %1").arg(wm.version)));
    out.version = static_cast<Version>(wm.version);
    out.community = detail::toByteArray(wm.community);

    if (const auto * tagged = std::get_if<asn1::implicit<4, wire::trap_pdu>>(&wm.data)) {
        const wire::trap_pdu & wt = tagged->value;
        const auto s = wt.agent_addr.value.span();
        if (s.size() != 4)
            return std::unexpected(
                Error::semantic(QStringLiteral("trap agent-addr must be exactly 4 octets, got %1").arg(s.size())));
        auto varbinds = detail::varBindsFromWire(wt.bindings);
        if (!varbinds)
            return std::unexpected(varbinds.error());
        TrapPduV1 t;
        t.enterprise = Oid::fromWire(wt.enterprise);
        t.agentAddr = QHostAddress((std::to_integer<quint32>(s[0]) << 24) | (std::to_integer<quint32>(s[1]) << 16) |
                                   (std::to_integer<quint32>(s[2]) << 8) | std::to_integer<quint32>(s[3]));
        t.genericTrap = static_cast<GenericTrap>(wt.generic_trap);
        t.specificTrap = wt.specific_trap;
        t.timeStamp = wt.time_stamp.value;
        t.varbinds = std::move(*varbinds);
        out.pdu = std::move(t);
        return out;
    }
    auto converted = detail::pduFromWire(wm.data);
    if (!converted)
        return std::unexpected(converted.error());
    out.pdu = std::move(*converted);
    return out;
}

namespace detail {

// RFC 3417 §8(1): SNMP messages must use definite-length BER throughout —
// "use of the indefinite form encoding is prohibited", for the message
// wrapper and everything inside. The generic asn1 BER decoder rightly
// accepts indefinite lengths (X.690 allows them); this transport-mapping
// prohibition is SNMP-specific, so it is checked here. Recurses through
// constructed elements only; primitive contents are opaque at this level
// (nested BER documents like USM parameters get their own scan).
inline bool hasIndefiniteLength(asn1::bytes_view data, int depth = 0) noexcept {
    constexpr int maxDepth = 16;
    if (depth > maxDepth)
        return true; // pathological nesting: reject rather than under-scan
    asn1::reader<asn1::ber> r(data, maxDepth);
    while (!r.empty()) {
        auto el = r.next();
        if (!el)
            return false; // malformed: let the decoder produce the precise BER error
        if (el->indefinite)
            return true;
        if (el->constructed && hasIndefiniteLength(el->content, depth + 1))
            return true;
    }
    return false;
}

inline Error indefiniteLengthError() {
    return Error::semantic(QStringLiteral("indefinite-length BER is prohibited in SNMP messages (RFC 3417 §8)"));
}

} // namespace detail

inline std::expected<Message, Error> Message::decode(QByteArrayView datagram) {
    if (detail::hasIndefiniteLength(asn1::buffer_view(datagram)))
        return std::unexpected(detail::indefiniteLengthError());
    auto wm = wire::decode(asn1::buffer_view(datagram));
    if (!wm)
        return std::unexpected(Error::ber(wm.error()));
    return fromWire(*wm);
}

// --- cheap request-id peek -----------------------------------------------------//
//
// Extracts the request-id with a shallow TLV walk (four bounds-checked header
// parses, zero allocation, no full decode) so a transport can correlate every
// incoming datagram against its in-flight table before paying for one real
// Message::decode() on the matched session. Returns std::nullopt — never
// throws — for the v1 Trap-PDU (which has no request-id), for SNMPv3-framed
// messages (different structure after the version field) and for anything
// malformed. A nullopt is NOT a verdict on the datagram (full decode decides
// that); a value is NOT a guarantee the rest of the message parses.
namespace detail {

// Two's-complement INTEGER contents of an element, if it is a primitive
// INTEGER whose value fits qint32. Tolerates non-minimal encodings — the
// strict check belongs to the full decode; a peek that correlates first
// lets the session surface the decode diagnostic on the right pending
// request. Anything beyond 8 octets cannot be a 32-bit value from any
// real sender.
inline std::optional<qint32> peekInt32(const asn1::result<asn1::element> & el) noexcept {
    if (!el || el->tag != asn1::tags::integer || el->constructed)
        return std::nullopt;
    const auto c = el->content;
    if (c.empty() || c.size() > 8)
        return std::nullopt;
    qint64 v = (std::to_integer<quint8>(c[0]) & 0x80) != 0 ? -1 : 0;
    for (const std::byte b : c)
        v = (v << 8) | std::to_integer<quint8>(b);
    if (v < std::numeric_limits<qint32>::min() || v > std::numeric_limits<qint32>::max())
        return std::nullopt;
    return static_cast<qint32>(v);
}

} // namespace detail

inline std::optional<qint32> peekRequestId(QByteArrayView datagram) noexcept {
    constexpr std::uint32_t maxDepth = 16; // SNMP nests ~6 deep; bounds indefinite-length scans
    asn1::reader<asn1::ber> outer(asn1::buffer_view(datagram), maxDepth);

    auto msg = outer.next(); // Message ::= SEQUENCE
    if (!msg || msg->tag != asn1::tags::sequence || !msg->constructed)
        return std::nullopt;

    asn1::reader<asn1::ber> fields(msg->content, maxDepth);
    auto version = fields.next(); // version INTEGER
    if (!version || version->tag != asn1::tags::integer || version->constructed)
        return std::nullopt;
    auto community = fields.next(); // community OCTET STRING (v3 has a SEQUENCE here)
    if (!community || community->tag != asn1::tags::octet_string)
        return std::nullopt;
    auto pdu = fields.next(); // [N] IMPLICIT PDU
    if (!pdu || pdu->tag.cls != asn1::tag_class::context_specific || !pdu->constructed)
        return std::nullopt;
    if (pdu->tag.number == 4 || pdu->tag.number > 8)
        return std::nullopt; // v1 Trap-PDU has no request-id; unknown tags have unknown shapes

    asn1::reader<asn1::ber> inner(pdu->content, maxDepth);
    return detail::peekInt32(inner.next()); // request-id INTEGER, first PDU field
}

// Shallow community extraction for the session's response filter: same TLV
// walk as peekRequestId, stopping at the community field. Returns a view
// INTO `datagram` (valid only while the datagram bytes live) so the caller
// can compare without allocating; mismatches are dropped without consuming
// the pending request (RFC 1157 §4.1.1 discard rule). nullopt for anything
// that does not parse that far — including v3 messages, whose msgGlobalData
// SEQUENCE sits where v1/v2c put the community. Never throws.
[[nodiscard]] inline std::optional<QByteArrayView> peekCommunity(QByteArrayView datagram) noexcept {
    constexpr std::uint32_t maxDepth = 16;
    asn1::reader<asn1::ber> outer(asn1::buffer_view(datagram), maxDepth);
    const auto msg = outer.next(); // Message ::= SEQUENCE
    if (!msg || msg->tag != asn1::tags::sequence || !msg->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> fields(msg->content, maxDepth);
    const auto version = fields.next(); // INTEGER version
    if (!version || version->tag != asn1::tags::integer || version->constructed)
        return std::nullopt;
    // Constructed OCTET STRINGs are segmented; a view over the raw contents
    // would compare TLV framing, not the community — reject those here.
    const auto community = fields.next();
    if (!community || community->tag != asn1::tags::octet_string || community->constructed)
        return std::nullopt;
    return QByteArrayView(reinterpret_cast<const char *>(community->content.data()),
                          static_cast<qsizetype>(community->content.size()));
}

// v3 sibling of peekRequestId: extracts msgGlobalData.msgID (RFC 3412 §6.2)
// with the same shallow-walk contract — zero alloc, never throws, nullopt
// for non-v3 messages (version octet != 3) and for garbage. msgID is the
// correct v3 correlation key: it is always plaintext, while the request-id
// inside ScopedPduData may be encrypted under authPriv.
[[nodiscard]] inline std::optional<qint32> peekMsgId(QByteArrayView datagram) noexcept {
    constexpr std::uint32_t maxDepth = 16;
    asn1::reader<asn1::ber> outer(asn1::buffer_view(datagram), maxDepth);
    const auto msg = outer.next(); // SNMPv3Message ::= SEQUENCE
    if (!msg || msg->tag != asn1::tags::sequence || !msg->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> fields(msg->content, maxDepth);
    if (detail::peekInt32(fields.next()) != 3) // msgVersion must be 3
        return std::nullopt;
    const auto globalData = fields.next(); // HeaderData ::= SEQUENCE
    if (!globalData || globalData->tag != asn1::tags::sequence || !globalData->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> header(globalData->content, maxDepth);
    return detail::peekInt32(header.next()); // msgID INTEGER (0..2147483647)
}

// Raw version octet of any SNMP message (0=v1, 1=v2c, 3=v3) — the dispatch
// key for receivers that take all versions on one socket (e.g. a port-162
// trap sink choosing between Message::decode and V3Message::decode). Same
// shallow contract as the other peeks: zero alloc, never throws, nullopt for
// garbage. Returns the raw INTEGER, not qsnmp::Version, because unknown
// future versions must remain representable to be counted/dropped sanely.
[[nodiscard]] inline std::optional<qint32> peekVersion(QByteArrayView datagram) noexcept {
    constexpr std::uint32_t maxDepth = 16;
    asn1::reader<asn1::ber> outer(asn1::buffer_view(datagram), maxDepth);
    const auto msg = outer.next(); // Message / SNMPv3Message ::= SEQUENCE
    if (!msg || msg->tag != asn1::tags::sequence || !msg->constructed)
        return std::nullopt;
    asn1::reader<asn1::ber> fields(msg->content, maxDepth);
    return detail::peekInt32(fields.next());
}

} // namespace qsnmp
