// qsnmp — asynchronous SNMP Manager and Agent for Qt 6.
//
// Manager session layer: QSnmpSession (get / getNext / getBulk / set /
// walk / sendInform), QSnmpTrapListener (v1 traps, v2c traps and informs,
// with automatic inform acknowledgment per RFC 3416 §4.2.7), and the
// typed QSnmpError mapping.
//
// Error philosophy: every operation returns
//   QTask<std::expected<T, QSnmpError>>
// so failures are values. v2c per-varbind exceptions (noSuchObject,
// noSuchInstance, endOfMibView) are NOT errors — they stay in the
// returned varbinds (Value::isException()). Non-coroutine consumers use
// QTask's .then()/.toFuture().
//
// Thread affinity follows the transport layer: a session/listener and all
// coroutines it returns live on one thread with a running event loop, and
// must outlive those coroutines.
#pragma once

#include <expected>
#include <optional>
#include <stop_token>
#include <utility>

#include <QtCore/QElapsedTimer>
#include <QtCore/QString>

#include <asn1/reader.hpp>

#include <qsnmp/message.hpp>
#include <qsnmp/transport.hpp>

namespace qsnmp {

// peekRequestId for transport correlation now lives in the codec layer
// (qsnmp/message.hpp, included above) — same signature and semantics as the
// interim version that briefly lived here.

// ------------------------------------------------------------------
// peekCommunity — shallow community extraction for the response filter
// ------------------------------------------------------------------
//
// Same TLV walk as peekRequestId, stopping at the community field. Returns
// a view INTO `datagram` (valid only while the datagram bytes live); the
// session's transport ResponseFilter compares it against the configured
// community to discard unauthenticated injections without consuming the
// pending request (RFC 1157 §4.1.1). Returns nullopt for anything that
// does not parse that far. Never throws.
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
    const auto community = fields.next(); // OCTET STRING community
    if (!community || community->tag != asn1::tags::octet_string || community->constructed)
        return std::nullopt;
    return QByteArrayView(reinterpret_cast<const char *>(community->content.data()),
                          static_cast<qsizetype>(community->content.size()));
}

// ------------------------------------------------------------------
// QSnmpError
// ------------------------------------------------------------------

[[nodiscard]] inline QString errorStatusName(ErrorStatus status) {
    switch (status) {
    case ErrorStatus::NoError:
        return QStringLiteral("noError");
    case ErrorStatus::TooBig:
        return QStringLiteral("tooBig");
    case ErrorStatus::NoSuchName:
        return QStringLiteral("noSuchName");
    case ErrorStatus::BadValue:
        return QStringLiteral("badValue");
    case ErrorStatus::ReadOnly:
        return QStringLiteral("readOnly");
    case ErrorStatus::GenErr:
        return QStringLiteral("genErr");
    case ErrorStatus::NoAccess:
        return QStringLiteral("noAccess");
    case ErrorStatus::WrongType:
        return QStringLiteral("wrongType");
    case ErrorStatus::WrongLength:
        return QStringLiteral("wrongLength");
    case ErrorStatus::WrongEncoding:
        return QStringLiteral("wrongEncoding");
    case ErrorStatus::WrongValue:
        return QStringLiteral("wrongValue");
    case ErrorStatus::NoCreation:
        return QStringLiteral("noCreation");
    case ErrorStatus::InconsistentValue:
        return QStringLiteral("inconsistentValue");
    case ErrorStatus::ResourceUnavailable:
        return QStringLiteral("resourceUnavailable");
    case ErrorStatus::CommitFailed:
        return QStringLiteral("commitFailed");
    case ErrorStatus::UndoFailed:
        return QStringLiteral("undoFailed");
    case ErrorStatus::AuthorizationError:
        return QStringLiteral("authorizationError");
    case ErrorStatus::NotWritable:
        return QStringLiteral("notWritable");
    case ErrorStatus::InconsistentName:
        return QStringLiteral("inconsistentName");
    }
    return QStringLiteral("error-status %1").arg(static_cast<qint32>(status));
}

// One error type for every manager-side failure. v1 legacy statuses
// (noSuchName, badValue, readOnly) are surfaced unchanged even on v2c
// sessions [compliance CC-6].
class QSnmpError {
public:
    enum class Kind : quint8 {
        Transport,  // timeout / cancellation / socket failure
        Decode,     // request would not encode, or response would not decode
        AgentError, // Response-PDU with error-status != noError
        Mismatch,   // decoded fine, but is not a valid response to the request
    };

    QSnmpError() = default;

    [[nodiscard]] static QSnmpError fromTransport(QSnmpTransportError e) {
        QSnmpError err;
        err.m_kind = Kind::Transport;
        err.m_text = e.detail;
        err.m_transport = std::move(e);
        return err;
    }

    [[nodiscard]] static QSnmpError fromDecode(Error e) {
        QSnmpError err;
        err.m_kind = Kind::Decode;
        err.m_text = e.text();
        err.m_decode = std::move(e);
        return err;
    }

    [[nodiscard]] static QSnmpError fromAgent(ErrorStatus status, qint32 errorIndex, std::optional<Oid> oid) {
        QSnmpError err;
        err.m_kind = Kind::AgentError;
        err.m_status = status;
        err.m_errorIndex = errorIndex;
        err.m_text = QStringLiteral("agent returned %1 (error-index %2%3)")
                         .arg(errorStatusName(status))
                         .arg(errorIndex)
                         .arg(oid ? QStringLiteral(", oid %1").arg(oid->toString()) : QString());
        err.m_errorOid = std::move(oid);
        return err;
    }

    [[nodiscard]] static QSnmpError mismatch(QString text) {
        QSnmpError err;
        err.m_kind = Kind::Mismatch;
        err.m_text = std::move(text);
        return err;
    }

    [[nodiscard]] Kind kind() const {
        return m_kind;
    }

    [[nodiscard]] const QString & text() const {
        return m_text;
    }

    [[nodiscard]] bool isTimeout() const {
        return m_transport && m_transport->kind == TransportErrorKind::Timeout;
    }

    [[nodiscard]] bool isCancelled() const {
        return m_transport && m_transport->kind == TransportErrorKind::Cancelled;
    }

    // Kind::Transport details (nullopt otherwise).
    [[nodiscard]] const std::optional<QSnmpTransportError> & transportError() const {
        return m_transport;
    }

    // Kind::Decode details (nullopt otherwise).
    [[nodiscard]] const std::optional<Error> & decodeError() const {
        return m_decode;
    }

    // Kind::AgentError details. errorIndex is 1-based per RFC 3416 §4.1
    // [compliance CC-4]; errorOid() resolves it against the request's
    // varbinds when in range.
    [[nodiscard]] ErrorStatus errorStatus() const {
        return m_status;
    }

    [[nodiscard]] qint32 errorIndex() const {
        return m_errorIndex;
    }

    [[nodiscard]] const std::optional<Oid> & errorOid() const {
        return m_errorOid;
    }

private:
    Kind m_kind = Kind::Mismatch;
    QString m_text;
    std::optional<QSnmpTransportError> m_transport;
    std::optional<Error> m_decode;
    ErrorStatus m_status = ErrorStatus::NoError;
    qint32 m_errorIndex = 0;
    std::optional<Oid> m_errorOid;
};

template<typename T>
using SnmpResult = std::expected<T, QSnmpError>;

// ------------------------------------------------------------------
// QSnmpSession
// ------------------------------------------------------------------

struct QSnmpSessionConfig {
    Endpoint target; // port 0 means the SNMP default, 161
    Version version = Version::V2c;
    QByteArray community = QByteArrayLiteral("public");
    QSnmpRetryPolicy retry{};                         // 1 s × 3 retries
    QHostAddress bindAddress = QHostAddress::AnyIPv4; // local bind of the transport socket
};

struct QSnmpWalkOptions {
    // GetBulk max-repetitions per iteration (v2c). Kept modest by default
    // so responses stay well under typical path MTUs [compliance TM-5].
    qint32 maxRepetitions = 20;
    // Stop after this many varbinds (0 = entire subtree).
    qsizetype maxResults = 0;
    // v2c only: set false to walk with getNext instead of getBulk (for
    // agents with broken GetBulk). v1 always walks with getNext.
    bool useGetBulk = true;
};

// A manager-side conversation with one agent. One session per thread; the
// session must outlive every task it returns.
class QSnmpSession {
public:
    explicit QSnmpSession(QSnmpSessionConfig config)
        : m_config(std::move(config)),
          m_transport(peekRequestId) {
        if (m_config.target.port == 0)
            m_config.target.port = 161;
        m_uptime.start();
    }

    // Binds the transport socket. Lazily called by the first request;
    // call it eagerly to surface bind errors early. Idempotent.
    std::expected<void, QSnmpError> open() {
        if (m_transport.isOpen())
            return {};
        if (auto bound = m_transport.open(m_config.bindAddress); !bound)
            return std::unexpected(
                QSnmpError::fromTransport(QSnmpTransportError{TransportErrorKind::NotOpen, bound.error(), 0}));
        return {};
    }

    // RFC 3416 §4.2.1. Values in the returned varbinds may be v2c
    // exceptions (Value::isException()); that is not an error.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> get(QList<Oid> oids, std::stop_token st = {}) {
        return request(makeGetStyle(PduType::GetRequest, std::move(oids)), st);
    }

    // RFC 3416 §4.2.2.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> getNext(QList<Oid> oids, std::stop_token st = {}) {
        return request(makeGetStyle(PduType::GetNextRequest, std::move(oids)), st);
    }

    // RFC 3416 §4.2.3. v2c only: on a v1 session this is rejected up front
    // with Kind::Mismatch — qsnmp does NOT silently downgrade getBulk to
    // getNext (the result shapes differ); walk() is the API that adapts
    // its iteration verb to the session version [compliance CX-1].
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> getBulk(QList<Oid> oids, qint32 nonRepeaters, qint32 maxRepetitions,
                                                           std::stop_token st = {}) {
        if (m_config.version == Version::V1)
            co_return std::unexpected(QSnmpError::mismatch(
                QStringLiteral("GetBulkRequest requires SNMPv2c (RFC 3416 §4.2.3); use getNext or walk on v1")));
        Pdu pdu = makeGetStyle(PduType::GetBulkRequest, std::move(oids));
        pdu.nonRepeaters = nonRepeaters;
        pdu.maxRepetitions = maxRepetitions;
        co_return co_await request(std::move(pdu), st);
    }

    // RFC 3416 §4.2.5.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> set(QList<VarBind> varbinds, std::stop_token st = {}) {
        Pdu pdu;
        pdu.type = PduType::SetRequest;
        pdu.varbinds = std::move(varbinds);
        return request(std::move(pdu), st);
    }

    // Retrieves the subtree under `root`: getNext iteration on v1 (where a
    // noSuchName error terminates the walk), getBulk on v2c. Terminates on
    // endOfMibView or on the first OID outside the subtree, and fails with
    // Kind::Mismatch if the agent returns a non-increasing OID (a looping
    // agent would otherwise walk forever, RFC 3416 §4.2.2.1).
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> walk(Oid root, QSnmpWalkOptions options = {},
                                                        std::stop_token st = {}) {
        QList<VarBind> out;
        Oid cursor = root;
        const bool bulk = m_config.version != Version::V1 && options.useGetBulk;
        for (;;) {
            SnmpResult<QList<VarBind>> batch =
                bulk ? co_await getBulk({cursor}, 0, options.maxRepetitions, st) : co_await getNext({cursor}, st);
            if (!batch) {
                if (m_config.version == Version::V1 && batch.error().kind() == QSnmpError::Kind::AgentError &&
                    batch.error().errorStatus() == ErrorStatus::NoSuchName)
                    co_return out; // v1 end-of-mib (no endOfMibView in v1)
                co_return std::unexpected(batch.error());
            }
            if (batch->isEmpty())
                co_return out; // defensive: agent answered with nothing
            for (VarBind & vb : *batch) {
                if (vb.value.type() == Value::Type::EndOfMibView)
                    co_return out;
                if (!vb.oid.startsWith(root))
                    co_return out; // left the subtree
                if (!(cursor < vb.oid))
                    co_return std::unexpected(QSnmpError::mismatch(
                        QStringLiteral("agent returned non-increasing OID %1 after %2 — aborting walk")
                            .arg(vb.oid.toString(), cursor.toString())));
                cursor = vb.oid;
                out.append(std::move(vb));
                if (options.maxResults > 0 && out.size() >= options.maxResults)
                    co_return out;
            }
        }
    }

    // Sends an acknowledged notification (InformRequest, RFC 3416 §4.2.6/7;
    // v2c only). sysUpTime.0 and snmpTrapOID.0 are prepended automatically;
    // resolves once the receiver acknowledges with a Response, retrying per
    // the session policy otherwise.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> sendInform(Oid trapOid, QList<VarBind> varbinds,
                                                              std::stop_token st = {}) {
        if (m_config.version == Version::V1)
            co_return std::unexpected(
                QSnmpError::mismatch(QStringLiteral("InformRequest requires SNMPv2c (RFC 3416)")));
        Pdu pdu;
        pdu.type = PduType::InformRequest;
        pdu.varbinds.reserve(varbinds.size() + 2);
        pdu.varbinds.append(VarBind{sysUpTimeInstance(), Value::timeTicks(uptimeTicks())});
        pdu.varbinds.append(VarBind{snmpTrapOidInstance(), Value::oid(std::move(trapOid))});
        pdu.varbinds.append(std::move(varbinds));
        co_return co_await request(std::move(pdu), st);
    }

    [[nodiscard]] const QSnmpSessionConfig & config() const {
        return m_config;
    }

    // Underlying transport: stats(), pendingCount(), socket tuning.
    [[nodiscard]] QSnmpTransport & transport() {
        return m_transport;
    }

    // sysUpTime.0 (1.3.6.1.2.1.1.3.0) and snmpTrapOID.0 (1.3.6.1.6.3.1.1.4.1.0).
    [[nodiscard]] static Oid sysUpTimeInstance() {
        return Oid{1, 3, 6, 1, 2, 1, 1, 3, 0};
    }

    [[nodiscard]] static Oid snmpTrapOidInstance() {
        return Oid{1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0};
    }

    // TimeTicks (centiseconds) since this session was created.
    [[nodiscard]] quint32 uptimeTicks() const {
        return static_cast<quint32>(static_cast<quint64>(m_uptime.elapsed() / 10));
    }

private:
    static Pdu makeGetStyle(PduType type, QList<Oid> oids) {
        Pdu pdu;
        pdu.type = type;
        pdu.varbinds.reserve(oids.size());
        for (Oid & oid : oids)
            pdu.varbinds.append(VarBind{std::move(oid), Value::null()});
        return pdu;
    }

    // The shared verb core: allocate id, encode, send with retries, decode
    // once, check, map errors.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> request(Pdu pdu, std::stop_token st) {
        if (auto opened = open(); !opened)
            co_return std::unexpected(opened.error());

        pdu.requestId = m_transport.allocateRequestId();
        const Message msg{m_config.version, m_config.community, pdu};
        const auto encoded = msg.encode();
        if (!encoded)
            co_return std::unexpected(QSnmpError::fromDecode(encoded.error()));

        // Response filter: a correlated datagram whose community does not
        // match is unauthenticated noise — it is dropped (counted as
        // transport().stats().droppedFiltered) WITHOUT consuming the
        // pending request, per the RFC 1157 §4.1.1 discard rule. An
        // off-path attacker guessing the request-id but not the community
        // cannot abort a live request; the genuine response still lands.
        auto raw = co_await m_transport.sendRequest(*encoded, m_config.target, pdu.requestId, m_config.retry, st,
                                                    [community = m_config.community](const QByteArray & datagram) {
                                                        return peekCommunity(datagram) == QByteArrayView(community);
                                                    });
        if (!raw)
            co_return std::unexpected(QSnmpError::fromTransport(std::move(raw.error())));

        auto decoded = Message::decode(*raw);
        if (!decoded)
            co_return std::unexpected(QSnmpError::fromDecode(decoded.error()));

        co_return checkResponse(std::move(*decoded), pdu);
    }

    SnmpResult<QList<VarBind>> checkResponse(Message response, const Pdu & sent) const {
        Pdu * p = std::get_if<Pdu>(&response.pdu);
        if (!p || p->type != PduType::Response)
            return std::unexpected(QSnmpError::mismatch(
                QStringLiteral("expected a Response-PDU, got PDU type %1").arg(static_cast<int>(response.pduType()))));
        // The transport already matched the correlation id; re-check the
        // decoded value plus the envelope [compliance CC-1].
        if (p->requestId != sent.requestId)
            return std::unexpected(
                QSnmpError::mismatch(QStringLiteral("response request-id %1 does not echo request %2")
                                         .arg(p->requestId)
                                         .arg(sent.requestId)));
        if (response.version != m_config.version)
            return std::unexpected(
                QSnmpError::mismatch(QStringLiteral("response version %1 does not match session version %2")
                                         .arg(static_cast<qint32>(response.version))
                                         .arg(static_cast<qint32>(m_config.version))));
        // Defense-in-depth backstop only: community mismatches are
        // discarded at the transport (response filter) without consuming
        // the request, per RFC 1157 §4.1.1 — a datagram reaching this
        // check has already passed the shallow community comparison.
        if (response.community != m_config.community)
            return std::unexpected(
                QSnmpError::mismatch(QStringLiteral("response community does not match session community")));

        if (p->errorStatus != ErrorStatus::NoError) {
            // Values in an error response are ignored [compliance CC-7];
            // resolve the 1-based error-index against what we sent [CC-4].
            std::optional<Oid> oid;
            if (p->errorIndex >= 1 && p->errorIndex <= sent.varbinds.size())
                oid = sent.varbinds[p->errorIndex - 1].oid;
            return std::unexpected(QSnmpError::fromAgent(p->errorStatus, p->errorIndex, std::move(oid)));
        }
        return std::move(p->varbinds);
    }

    QSnmpSessionConfig m_config;
    QSnmpTransport m_transport;
    QElapsedTimer m_uptime;
};

// ------------------------------------------------------------------
// QSnmpTrapListener
// ------------------------------------------------------------------

// One received notification, normalized across versions.
struct QSnmpNotification {
    Endpoint source;
    Version version = Version::V2c;
    QByteArray community;
    bool isInform = false;
    // v2c: from the snmpTrapOID.0 varbind (empty if the sender omitted it).
    // v1: synthesized per RFC 3584 §3.1.
    Oid trapOid;
    quint32 sysUpTime = 0; // TimeTicks
    // The varbind list as received (for v2c this includes the leading
    // sysUpTime.0 / snmpTrapOID.0 pair when present).
    QList<VarBind> varbinds;
    // Original v1 trap fields when version == V1.
    std::optional<TrapPduV1> v1;
};

// Notification receiver (default port 162). Decodes v1 Trap-PDUs, v2c
// SNMPv2-Traps and InformRequests; informs are acknowledged automatically
// (Response with the same request-id and varbinds, sent from the bound
// socket, RFC 3416 §4.2.7) before being surfaced.
class QSnmpTrapListener {
public:
    QSnmpTrapListener() = default;

    std::expected<void, QString> start(const QHostAddress & address = QHostAddress::AnyIPv4, quint16 port = 162) {
        return m_listener.bind(address, port);
    }

    [[nodiscard]] bool isActive() const {
        return m_listener.isBound();
    }

    [[nodiscard]] quint16 localPort() const {
        return m_listener.localPort();
    }

    // Resolves with the next notification. Malformed datagrams and
    // non-notification PDUs are counted and skipped, not surfaced. Errors
    // are cancellation states (wasStopped / wasDestroyed), as for
    // QSnmpDatagramListener::next().
    QtCoroutine::QTask<std::expected<QSnmpNotification, QtCoroutine::utils::AwaitCancelled>>
    next(std::stop_token st = {}) {
        for (;;) {
            auto datagram = co_await m_listener.next(st);
            if (!datagram)
                co_return std::unexpected(datagram.error());
            if (auto notification = process(*datagram))
                co_return std::move(*notification);
        }
    }

    // Datagrams that would not decode as SNMP.
    [[nodiscard]] quint64 malformedCount() const {
        return m_malformed;
    }

    // Well-formed SNMP that is not a notification (e.g. a stray GetRequest).
    [[nodiscard]] quint64 ignoredCount() const {
        return m_ignored;
    }

    [[nodiscard]] quint64 informsAcked() const {
        return m_informsAcked;
    }

    // Underlying pump — e.g. setBufferLimit() for flood protection.
    [[nodiscard]] QSnmpDatagramListener & listener() {
        return m_listener;
    }

private:
    std::optional<QSnmpNotification> process(const QNetworkDatagram & datagram) {
        auto decoded = Message::decode(datagram.data());
        if (!decoded) {
            ++m_malformed;
            return std::nullopt;
        }
        Message & msg = *decoded;
        QSnmpNotification n;
        n.source = Endpoint{datagram.senderAddress(), static_cast<quint16>(datagram.senderPort())};
        n.version = msg.version;
        n.community = msg.community;

        if (auto * trap = std::get_if<TrapPduV1>(&msg.pdu)) {
            n.trapOid = v1TrapOid(*trap); // RFC 3584 §3.1
            n.sysUpTime = trap->timeStamp;
            n.varbinds = trap->varbinds;
            n.v1 = std::move(*trap);
            return n;
        }

        const Pdu & pdu = std::get<Pdu>(msg.pdu);
        if (pdu.type != PduType::TrapV2 && pdu.type != PduType::InformRequest) {
            ++m_ignored;
            return std::nullopt;
        }
        n.isInform = pdu.type == PduType::InformRequest;
        // RFC 3416 §4.2.6: varbinds lead with sysUpTime.0, snmpTrapOID.0.
        // Tolerate senders that misplace them: scan instead of indexing.
        for (const VarBind & vb : pdu.varbinds) {
            if (vb.oid == QSnmpSession::sysUpTimeInstance() && vb.value.timeTicks())
                n.sysUpTime = *vb.value.timeTicks();
            else if (vb.oid == QSnmpSession::snmpTrapOidInstance() && vb.value.oid())
                n.trapOid = *vb.value.oid();
        }
        n.varbinds = pdu.varbinds;
        if (n.isInform)
            ackInform(n.source, msg, pdu); // before surfacing (§4.2.7)
        return n;
    }

    void ackInform(const Endpoint & to, const Message & msg, const Pdu & inform) {
        Pdu response = inform;
        response.type = PduType::Response;
        response.errorStatus = ErrorStatus::NoError;
        response.errorIndex = 0;
        Message ack{msg.version, msg.community, std::move(response)};
        auto encoded = ack.encode();
        if (encoded && encoded->size() > maxDatagramSize) {
            // §4.2.7: if the echo would not fit, answer tooBig with an
            // empty varbind list instead.
            std::get<Pdu>(ack.pdu).varbinds.clear();
            std::get<Pdu>(ack.pdu).errorStatus = ErrorStatus::TooBig;
            encoded = ack.encode();
        }
        if (encoded && m_listener.send(*encoded, to) >= 0)
            ++m_informsAcked;
    }

    // RFC 3584 §3.1: map a v1 trap to the v2 snmpTrapOID value.
    static Oid v1TrapOid(const TrapPduV1 & trap) {
        const auto generic = static_cast<qint32>(trap.genericTrap);
        if (generic >= 0 && generic <= 5) // coldStart..egpNeighborLoss
            return Oid{1, 3, 6, 1, 6, 3, 1, 1, 5, static_cast<quint64>(generic + 1)};
        // enterpriseSpecific: enterprise.0.specificTrap
        return trap.enterprise.appended(0).appended(static_cast<quint64>(trap.specificTrap));
    }

    QSnmpDatagramListener m_listener;
    quint64 m_malformed = 0;
    quint64 m_ignored = 0;
    quint64 m_informsAcked = 0;
};

} // namespace qsnmp
