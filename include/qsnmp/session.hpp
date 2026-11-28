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

#include <algorithm>
#include <expected>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <utility>
#include <vector>

#include <QtCore/QElapsedTimer>
#include <QtCore/QMap>
#include <QtCore/QRandomGenerator>
#include <QtCore/QString>

#include <asn1/reader.hpp>

#include <qsnmp/crypto.hpp>
#include <qsnmp/message.hpp>
#include <qsnmp/transport.hpp>
#include <qsnmp/usm.hpp>
#include <qsnmp/v3message.hpp>

namespace qsnmp {

// The shallow-peek family (peekRequestId, peekCommunity, peekMsgId) lives in
// the codec layer (qsnmp/message.hpp, included above) — same signatures and
// semantics as the interim versions that briefly lived here.

// ------------------------------------------------------------------
// QSnmpV3User — USM credentials for an SNMPv3 session
// ------------------------------------------------------------------
//
// Setting QSnmpSessionConfig::v3User switches the session to SNMPv3: the
// flow layer performs engine discovery (RFC 3414 §4), timeliness
// synchronization (§2.3), msgID correlation, signing/verification and (with
// QSNMP_WITH_PRIVACY) encryption automatically. Passwords are localized to
// the discovered engine per RFC 3414 A.2; the privacy key derives via the
// AUTH protocol's hash, as the RFC specifies.
struct QSnmpV3User {
    QByteArray userName;
    usm::AuthProtocol authProtocol = usm::AuthProtocol::None;
    QByteArray authPassword;
    usm::PrivProtocol privProtocol = usm::PrivProtocol::None;
    QByteArray privPassword;
    SecurityLevel securityLevel = SecurityLevel::NoAuthNoPriv;

    // nullopt when coherent; otherwise a description of the problem.
    [[nodiscard]] std::optional<QString> validate() const {
        if (userName.isEmpty())
            return QStringLiteral("v3 user name is empty");
        if (securityLevel != SecurityLevel::NoAuthNoPriv && authProtocol == usm::AuthProtocol::None)
            return QStringLiteral("security level requires an authentication protocol");
        if (securityLevel == SecurityLevel::AuthPriv) {
            if (privProtocol == usm::PrivProtocol::None)
                return QStringLiteral("authPriv requires a privacy protocol");
            if (!crypto::privacyCompiled)
                return QStringLiteral("authPriv requested but qsnmp was built without QSNMP_WITH_PRIVACY");
        }
        return std::nullopt;
    }
};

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
        Security,   // v3: USM Report (wrong digest, unknown user, ...) or credential problem
        // v3: the session's engine ID check refused the authoritative engine
        // found by discovery (QSnmpSession::setEngineIdCheck). Nothing was
        // addressed to that engine ID or signed with a key localized to it.
        // On a rediscovery, the request that drew the new engine's Report
        // had already gone out under the previous engine's key.
        EngineIdRefused,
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

    // v3 security failures. `stat` identifies the usmStats counter when the
    // error came from a Report-PDU (nullopt for local credential problems).
    [[nodiscard]] static QSnmpError security(QString text, std::optional<usm::UsmStat> stat = std::nullopt) {
        QSnmpError err;
        err.m_kind = Kind::Security;
        err.m_text = std::move(text);
        err.m_usmStat = stat;
        return err;
    }

    // The engine ID check refused `engineId`, the snmpEngineID the agent
    // announced in its discovery Report.
    [[nodiscard]] static QSnmpError engineIdRefused(QByteArray engineId) {
        QSnmpError err;
        err.m_kind = Kind::EngineIdRefused;
        err.m_text = QStringLiteral("engine ID check refused the discovered authoritative engine %1")
                         .arg(QString::fromLatin1(engineId.toHex()));
        err.m_engineId = std::move(engineId);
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

    // Kind::Security details: which usmStats counter the agent reported
    // (nullopt for local credential problems or non-Report security errors).
    [[nodiscard]] const std::optional<usm::UsmStat> & usmStat() const {
        return m_usmStat;
    }

    // Kind::EngineIdRefused details: the refused engine ID (empty otherwise).
    [[nodiscard]] const QByteArray & refusedEngineId() const {
        return m_engineId;
    }

private:
    Kind m_kind = Kind::Mismatch;
    QString m_text;
    std::optional<QSnmpTransportError> m_transport;
    std::optional<Error> m_decode;
    ErrorStatus m_status = ErrorStatus::NoError;
    qint32 m_errorIndex = 0;
    std::optional<Oid> m_errorOid;
    std::optional<usm::UsmStat> m_usmStat;
    QByteArray m_engineId;
};

template<typename T>
using SnmpResult = std::expected<T, QSnmpError>;

// ------------------------------------------------------------------
// QSnmpSession
// ------------------------------------------------------------------

struct QSnmpSessionConfig {
    Endpoint target;                // port 0 means the SNMP default, 161
    Version version = Version::V2c; // community sessions; ignored when v3User is set
    QByteArray community = QByteArrayLiteral("public");
    QSnmpRetryPolicy retry{};                         // 1 s × 3 retries
    QHostAddress bindAddress = QHostAddress::AnyIPv4; // local bind of the transport socket
    // Setting this switches the session to SNMPv3/USM — engine discovery,
    // timeliness sync, signing and (with QSNMP_WITH_PRIVACY) encryption are
    // automatic. `version` and `community` are then unused.
    std::optional<QSnmpV3User> v3User;
    QByteArray contextName; // v3 contextName (default: the empty context)
};

// What a v3 session knows about the agent's authoritative engine (RFC 3414
// §2.3 / §4); a snapshot taken by QSnmpSession::engineInfo().
struct QSnmpEngineInfo {
    bool discovered = false; // engineId learned by discovery and allowed by the engine ID check
    bool timeSynced = false; // boots/time adopted from an authenticated message (auth levels only)
    QByteArray engineId;     // snmpEngineID; empty until discovered, and always on v1/v2c
    qint32 boots = 0;        // snmpEngineBoots; 0 until timeSynced
    qint32 time = 0;         // snmpEngineTime extrapolated to now; 0 until timeSynced

    friend bool operator==(const QSnmpEngineInfo &, const QSnmpEngineInfo &) = default;
};

struct QSnmpGetAllOptions {
    // Upper bound of OIDs per GET request. getAll splits its input into
    // chunks of this size and issues them concurrently; the default keeps
    // typical requests well under path-MTU-sized datagrams, mirroring
    // walk's maxRepetitions default [compliance TM-5].
    qsizetype maxPerRequest = 20;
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

// One conceptual-table row assembled by walkTable: the index suffix that
// keys the row (RFC 2578 §7.7) and its cells by column arc.
struct QSnmpTableRow {
    Oid index;           // the arcs after the column arc
    QString indexDotted; // the same, pre-rendered dotted-decimal
    // column arc -> cell value; sparse tables leave holes.
    QMap<quint64, Value> columns;

    friend bool operator==(const QSnmpTableRow &, const QSnmpTableRow &) = default;
};

struct QSnmpTableOptions {
    // Column arcs to retrieve (e.g. {2, 8} for ifDescr + ifOperStatus).
    // Empty: one walk of the whole entry subtree. Non-empty: one walk per
    // declared column subtree, run concurrently — cheaper than walking a
    // wide table when few of its columns are wanted.
    QList<quint64> columns;
    QSnmpWalkOptions walk{}; // applies to each underlying walk
};

// A manager-side conversation with one agent. One session per thread; the
// session must outlive every task it returns.
class QSnmpSession {
public:
    explicit QSnmpSession(QSnmpSessionConfig config)
        : m_config(std::move(config)),
          // v3 correlates by the plaintext msgID (the inner request-id may
          // be encrypted); v1/v2c by the PDU request-id.
          m_transport(m_config.v3User ? QSnmpTransport::CorrelationIdPeek(peekMsgId)
                                      : QSnmpTransport::CorrelationIdPeek(peekRequestId)) {
        if (m_config.target.port == 0)
            m_config.target.port = 161;
        m_uptime.start();
        m_engine.salt = QRandomGenerator::global()->generate64();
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

    // Multi-OID get for OID lists of any size (RFC 3416 §4.2.1 puts no
    // limit on varbinds per PDU, but datagrams and agents do): splits the
    // input into GET PDUs of at most options.maxPerRequest varbinds,
    // issues the chunks concurrently on this session, and returns the
    // merged varbind list in request order. A tooBig agent error — or, on
    // v3, a request exceeding the negotiated msgMaxSize — halves the
    // offending chunk and retries, down to single-OID requests whose
    // tooBig is surfaced. Per-varbind exceptions are preserved, as for
    // get(). Any other error fails the whole call with the root-cause
    // error; still-running chunks are cancelled.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> getAll(QList<Oid> oids, QSnmpGetAllOptions options = {},
                                                          std::stop_token st = {}) {
        const qsizetype chunkSize = std::max<qsizetype>(1, options.maxPerRequest);
        if (oids.isEmpty())
            co_return QList<VarBind>{};
        if (oids.size() <= chunkSize)
            co_return co_await getSplitOnTooBig(std::move(oids), st);

        // One eagerly-started task per chunk; the transport correlates any
        // number of in-flight requests. A chunk that fails hard stops the
        // others through the shared stop source (chained to the caller's
        // token), so getAll never keeps hammering a dead agent.
        std::stop_source stop;
        std::stop_callback chain(st, [&stop] { stop.request_stop(); });

        std::vector<QtCoroutine::QTask<SnmpResult<QList<VarBind>>>> chunks;
        chunks.reserve(static_cast<std::size_t>((oids.size() + chunkSize - 1) / chunkSize));
        for (qsizetype i = 0; i < oids.size(); i += chunkSize)
            chunks.push_back(getAllChunk(oids.mid(i, chunkSize), stop));

        // GET responses echo their request's varbind order, so contiguous
        // chunks merged in chunk order restore the input order exactly.
        QList<VarBind> merged;
        merged.reserve(oids.size());
        std::optional<QSnmpError> firstError;
        for (auto & chunk : chunks) {
            auto result = co_await chunk;
            if (!result) {
                // Keep the root cause, not the cancellations it induced.
                if (!firstError || (firstError->isCancelled() && !result.error().isCancelled()))
                    firstError = std::move(result.error());
            } else if (!firstError) {
                merged.append(std::move(*result));
            }
        }
        if (firstError)
            co_return std::unexpected(std::move(*firstError));
        co_return merged;
    }

    // Retrieves the subtree under `root`: getNext iteration on v1 (where a
    // noSuchName error terminates the walk), getBulk on v2c. Terminates on
    // endOfMibView or on the first OID outside the subtree, and fails with
    // Kind::Mismatch if the agent returns a non-increasing OID (a looping
    // agent would otherwise walk forever, RFC 3416 §4.2.2.1).
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> walk(Oid root, QSnmpWalkOptions options = {},
                                                        std::stop_token st = {}) {
        QList<VarBind> out;
        // A walk root is a subtree prefix and may have fewer than the two
        // arcs BER can encode (X.690 packs the first two arcs into one
        // octet) — walking "1" must not fail on an unencodable varbind
        // name. Normalize the initial cursor by descending with 0-arcs:
        // getNext("1.0") is byte-identical on the wire to what mature
        // implementations send when walking "1". Subtree membership is
        // still checked against the original `root`.
        Oid cursor = root;
        while (cursor.size() < 2)
            cursor = cursor.appended(0);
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

    // Retrieves a conceptual table (RFC 2578 §7.7): walks the subtree
    // under `entryOid` (e.g. ifEntry, 1.3.6.1.2.1.2.2.1) and groups the
    // entryOid.column.index varbinds into rows keyed by index suffix,
    // returned in MIB index order. With options.columns set, only the
    // declared column subtrees are walked — concurrently, on this one
    // session. Varbinds in the subtree not shaped like a table cell (no
    // index arcs after the column arc) are skipped.
    QtCoroutine::QTask<SnmpResult<QList<QSnmpTableRow>>> walkTable(Oid entryOid, QSnmpTableOptions options = {},
                                                                   std::stop_token st = {}) {
        QMap<Oid, QSnmpTableRow> rows; // ascending-key iteration == MIB index order

        if (options.columns.isEmpty()) {
            auto walked = co_await walk(entryOid, options.walk, st);
            if (!walked)
                co_return std::unexpected(walked.error());
            for (VarBind & vb : *walked)
                addTableCell(rows, entryOid, std::move(vb));
            co_return rows.values();
        }

        QList<quint64> columns = options.columns;
        std::ranges::sort(columns);
        columns.erase(std::ranges::unique(columns).begin(), columns.end());

        // One eagerly-started walk per declared column, sharing the
        // transport's in-flight correlation; a walk that fails hard stops
        // the siblings through the shared stop source (chained to the
        // caller's token), as for getAll.
        std::stop_source stop;
        std::stop_callback chain(st, [&stop] { stop.request_stop(); });
        std::vector<QtCoroutine::QTask<SnmpResult<QList<VarBind>>>> walks;
        walks.reserve(static_cast<std::size_t>(columns.size()));
        for (const quint64 column : columns)
            walks.push_back(walkTableColumn(entryOid.appended(column), options.walk, stop));

        std::optional<QSnmpError> firstError;
        for (auto & columnWalk : walks) {
            auto result = co_await columnWalk;
            if (!result) {
                // Keep the root cause, not the cancellations it induced.
                if (!firstError || (firstError->isCancelled() && !result.error().isCancelled()))
                    firstError = std::move(result.error());
            } else if (!firstError) {
                for (VarBind & vb : *result)
                    addTableCell(rows, entryOid, std::move(vb));
            }
        }
        if (firstError)
            co_return std::unexpected(std::move(*firstError));
        co_return rows.values();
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

    // ---- SNMPv3 authoritative engine ---------------------------------

    enum class EngineIdDecision : quint8 { Allow, Refuse };

    // Receives the snmpEngineID from a discovery Report and decides whether
    // the session may talk to that engine.
    using EngineIdCheck = std::function<EngineIdDecision(const QByteArray & engineId)>;

    // Installs the engine ID check of a v3 session — e.g. trust on first
    // use: pin the engine ID the first discovery reports and refuse any
    // other later. No check (the default, or an empty function) allows
    // every engine; v1/v2c sessions never call it.
    //
    // The check runs synchronously on the session's thread, inside the
    // request that triggered the discovery, once per discovery: on the
    // first request, and again whenever the session rediscovers — after the
    // agent answers with usmStatsUnknownEngineIDs or with any usmStats
    // Report carrying another engine ID (how an engine with a new identity
    // answers a message for the old one; agents differ in the counter), and
    // after a refusal. Rediscovery is bounded per request (at most three
    // discoveries and checks, the first included): if the engine keeps
    // changing, the request fails with Kind::Mismatch.
    //
    // The check is stored once and called in place, so state it keeps in
    // itself (a mutable lambda's captures, a functor's members) persists
    // from one discovery to the next — a pin can live inside the callable.
    // Concurrent first requests (getAll chunks, walkTable columns) each run
    // a discovery, so each is checked. A usmStatsNotInTimeWindows resync
    // (e.g. after a reboot that bumped snmpEngineBoots) is not a discovery:
    // that Report is signed with the key localized to the allowed engine
    // ID, so it cannot come from another engine.
    //
    // It runs after the unauthenticated discovery Report is validated and
    // before any key is localized to the engine ID or any authenticated or
    // encrypted message is built for it: nothing is ever addressed to a
    // refused engine ID or signed with a key localized to it, beyond the
    // noAuthNoPriv probe that discovered it. Whatever answers at the target
    // may still have received one authenticated message: on a rediscovery,
    // the request that drew the Report went out (possibly encrypted) under
    // the previous engine's key, so an impostor that took over the address
    // holds that one message. The check detects a changed engine ID; it
    // does not authenticate the device, since the engine ID travels in
    // clear text and an impostor can announce the expected one.
    //
    // On Refuse the request fails with
    // QSnmpError::Kind::EngineIdRefused, the session forgets the engine,
    // and the next request discovers and checks again. The check must not
    // throw or destroy the session. It may call setEngineIdCheck(): it stays
    // alive until it returns, its answer stands for the discovery it was
    // called for, and the replacement checks the next discovery.
    //
    // Installing, replacing or clearing the check drops the engine the
    // session has discovered, so the next request rediscovers and the check
    // now in place sees that engine; a check installed after the first
    // request is never bypassed by the cached engine. Requests already in
    // flight finish with the keys they were sent under.
    void setEngineIdCheck(EngineIdCheck check) {
        m_engineIdCheck = check ? std::make_shared<const EngineIdCheck>(std::move(check)) : nullptr;
        m_engine.reset();
    }

    // The authoritative engine ID learned by v3 discovery (and allowed by
    // the engine ID check). Empty before discovery, after a refusal, and on
    // v1/v2c sessions.
    [[nodiscard]] const QByteArray & engineId() const {
        return m_engine.engineId;
    }

    // engineId() plus the discovery and timeliness state.
    [[nodiscard]] QSnmpEngineInfo engineInfo() const {
        return QSnmpEngineInfo{
            .discovered = m_engine.discovered,
            .timeSynced = m_engine.timeSynced,
            .engineId = m_engine.engineId,
            .boots = m_engine.timeSynced ? m_engine.boots : 0,
            .time = m_engine.estimatedTime(),
        };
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

    // tooBig from the agent (RFC 3416 §4.2.1) or, before any send, an
    // encoded request over the peer's negotiated msgMaxSize (v3): both
    // mean "this request must shrink".
    [[nodiscard]] static bool requestTooBig(const QSnmpError & e) {
        if (e.kind() == QSnmpError::Kind::AgentError && e.errorStatus() == ErrorStatus::TooBig)
            return true;
        return e.kind() == QSnmpError::Kind::Transport && e.transportError() &&
               e.transportError()->kind == TransportErrorKind::MessageTooLarge;
    }

    // get() that recovers from tooBig by recursive halving. Recovery is
    // sequential within a chunk — no request floods against an agent that
    // just declared itself overloaded.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> getSplitOnTooBig(QList<Oid> oids, std::stop_token st) {
        auto result = co_await get(oids, st);
        if (result || oids.size() < 2 || !requestTooBig(result.error()))
            co_return result;
        const qsizetype mid = oids.size() / 2;
        auto left = co_await getSplitOnTooBig(oids.mid(0, mid), st);
        if (!left)
            co_return left;
        auto right = co_await getSplitOnTooBig(oids.mid(mid), st);
        if (!right)
            co_return right;
        left->append(std::move(*right));
        co_return left;
    }

    // One getAll chunk: a hard failure stops the sibling chunks. The stop
    // source lives in getAll's frame, which awaits every chunk before
    // returning.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> getAllChunk(QList<Oid> oids, std::stop_source & stop) {
        auto result = co_await getSplitOnTooBig(std::move(oids), stop.get_token());
        if (!result && !result.error().isCancelled())
            stop.request_stop();
        co_return result;
    }

    // One declared-column walk for walkTable: a hard failure stops the
    // sibling column walks. The stop source lives in walkTable's frame,
    // which awaits every walk before returning.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> walkTableColumn(Oid columnRoot, QSnmpWalkOptions options,
                                                                   std::stop_source & stop) {
        auto result = co_await walk(std::move(columnRoot), options, stop.get_token());
        if (!result && !result.error().isCancelled())
            stop.request_stop();
        co_return result;
    }

    // entryOid.column.index → one cell of `rows`. A varbind with no index
    // arcs after the column cannot belong to a conceptual table and is
    // skipped; subtree membership is already guaranteed by walk().
    static void addTableCell(QMap<Oid, QSnmpTableRow> & rows, const Oid & entryOid, VarBind vb) {
        if (vb.oid.size() < entryOid.size() + 2)
            return;
        const auto arcs = vb.oid.arcs();
        const quint64 column = arcs[static_cast<std::size_t>(entryOid.size())];
        Oid index{std::vector<quint64>(arcs.begin() + entryOid.size() + 1, arcs.end())};
        auto it = rows.find(index);
        if (it == rows.end())
            it = rows.insert(index, QSnmpTableRow{index, index.toString(), {}});
        it->columns.insert(column, std::move(vb.value));
    }

    // The shared verb core: allocate id, encode, send with retries, decode
    // once, check, map errors. Routes to the v3 flow when configured.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> request(Pdu pdu, std::stop_token st) {
        if (auto opened = open(); !opened)
            co_return std::unexpected(opened.error());
        if (m_config.v3User)
            co_return co_await requestV3(std::move(pdu), st);

        pdu.requestId = m_transport.allocateRequestId();
        const Message msg{m_config.version, m_config.community, pdu};
        const auto encoded = msg.encode();
        if (!encoded)
            co_return std::unexpected(QSnmpError::fromDecode(encoded.error()));

        // Response filter: a correlated datagram whose community does not
        // match is unauthenticated noise — it is dropped (counted as
        // transport().stats().droppedFiltered) WITHOUT consuming the
        // pending request, per the RFC 1157 §4.1 step 3 discard rule. An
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
        // the request, per RFC 1157 §4.1 step 3 — a datagram reaching this
        // check has already passed the shallow community comparison.
        if (response.community != m_config.community)
            return std::unexpected(
                QSnmpError::mismatch(QStringLiteral("response community does not match session community")));

        return takeResult(*p, sent);
    }

    // Shared error-status tail (v1/v2c and v3 paths): values in an error
    // response are ignored [compliance CC-7]; the 1-based error-index is
    // resolved against what we sent [CC-4].
    static SnmpResult<QList<VarBind>> takeResult(Pdu & response, const Pdu & sent) {
        if (response.errorStatus != ErrorStatus::NoError) {
            std::optional<Oid> oid;
            if (response.errorIndex >= 1 && response.errorIndex <= sent.varbinds.size())
                oid = sent.varbinds[response.errorIndex - 1].oid;
            return std::unexpected(QSnmpError::fromAgent(response.errorStatus, response.errorIndex, std::move(oid)));
        }
        return std::move(response.varbinds);
    }

    // ---- SNMPv3 flow (RFC 3414 §3.2, non-authoritative side) ---------

    struct V3EngineState {
        bool discovered = false;
        bool timeSynced = false;
        QByteArray engineId;
        qint32 boots = 0;
        qint32 timeBase = 0;     // engineTime at the moment of sync
        QElapsedTimer sinceSync; // local extrapolation base
        QByteArray authKey;      // localized to engineId
        QByteArray privKey;      // localized to engineId (full Kul; usm slices)
        quint64 salt = 0;        // monotonic; seeded randomly per session
        qint64 peerMaxMsgSize = maxDatagramSize;

        [[nodiscard]] qint32 estimatedTime() const {
            if (!timeSynced)
                return 0;
            return timeBase + static_cast<qint32>(sinceSync.elapsed() / 1000);
        }

        // RFC 3414 §3.2.7b: adopt newer authoritative clock readings.
        void updateTimeline(const UsmParameters & usm) {
            if (usm.engineBoots > boots || (usm.engineBoots == boots && usm.engineTime > estimatedTime())) {
                boots = usm.engineBoots;
                timeBase = usm.engineTime;
                sinceSync.start();
                timeSynced = true;
            }
        }

        void reset() {
            *this = V3EngineState{.salt = salt}; // keep the salt counter monotonic
        }
    };

    [[nodiscard]] SecurityLevel v3Level() const {
        return m_config.v3User->securityLevel;
    }

    // Whether the engine state still describes `engineId`. Another request
    // may drop or replace the engine while a reply is outstanding; a reply
    // is applied (clock, size limit, reset) only to the engine it came from.
    [[nodiscard]] bool engineIs(const QByteArray & engineId) const {
        return m_engine.discovered && m_engine.engineId == engineId;
    }

    // Response filter for authenticated exchanges: accept what verifies
    // with our key, plus the unauthenticated identity-level Reports an
    // engine CANNOT sign (it has no user context yet), plus any
    // unauthenticated usmStats Report carrying another engine ID than the
    // one the message went to — the cue that a different engine now answers
    // at the target (fromAnotherEngine). Admitting those adds nothing a
    // forger could not already do with a usmStatsUnknownEngineIDs Report:
    // the session only rediscovers, and the probe's answer goes through the
    // engine ID check. Everything else — including forged "noAuthNoPriv
    // Response" injections and same-engine Reports the engine could have
    // signed — is dropped without consuming the pending request (same
    // defense as the community filter).
    [[nodiscard]] QSnmpTransport::ResponseFilter v3AuthFilter() const {
        return [authKey = m_engine.authKey, engineId = m_engine.engineId,
                proto = m_config.v3User->authProtocol](const QByteArray & datagram) {
            if (usm::verify(datagram, authKey, proto).has_value())
                return true;
            const auto msg = V3Message::decode(datagram);
            if (!msg || msg->securityLevel != SecurityLevel::NoAuthNoPriv)
                return false;
            const ScopedPdu * sp = msg->scopedPdu();
            if (sp == nullptr || sp->pdu.type != PduType::Report || sp->pdu.varbinds.isEmpty())
                return false;
            const auto stat = usm::usmStatFromOid(sp->pdu.varbinds.first().oid);
            if (fromAnotherEngine(*msg, stat, engineId))
                return true;
            return stat == usm::UsmStat::UnknownEngineIds || stat == usm::UsmStat::UnknownUserNames ||
                   stat == usm::UsmStat::UnsupportedSecLevels;
        };
    }

    // A usmStats Report whose msgAuthoritativeEngineID differs from the
    // engine the request was sent to: that engine is no longer the one
    // answering (agents differ in which counter they report for a message
    // addressed to an engine ID they do not have — usmStatsUnknownEngineIDs
    // per RFC 3414 §3.2 step 3, but e.g. usmStatsUnknownUserNames or
    // usmStatsWrongDigests elsewhere). The session takes it only as the cue
    // to rediscover; nothing in the unauthenticated Report is adopted.
    [[nodiscard]] static bool fromAnotherEngine(const V3Message & report, std::optional<usm::UsmStat> stat,
                                                const QByteArray & sentTo) {
        return stat.has_value() && report.usm.engineId != sentTo;
    }

    // The engine at the target changed again after this request already
    // rediscovered: two engines answering in turn. Bounded, and not a
    // credential problem, so not Kind::Security.
    [[nodiscard]] static QSnmpError engineChangedAgain(const QByteArray & reported = {}) {
        return QSnmpError::mismatch(
            QStringLiteral("authoritative engine changed again during the request%1; giving up")
                .arg(reported.isEmpty()
                         ? QString()
                         : QStringLiteral(" (Report from engine %1)").arg(QString::fromLatin1(reported.toHex()))));
    }

    // Sign/encrypt per `msg.securityLevel` with the session keys, enforce
    // the negotiated size limit, send, and hand back the raw response.
    QtCoroutine::QTask<SnmpResult<QByteArray>> exchangeV3(V3Message msg, QSnmpTransport::ResponseFilter filter,
                                                          std::stop_token st) {
        const QSnmpV3User & user = *m_config.v3User;
        const qint32 msgId = msg.msgId;
        std::expected<QByteArray, Error> bytes;
        if (msg.securityLevel == SecurityLevel::AuthPriv) {
            // The salt counter is owned here (flow layer) and consumed +
            // incremented inside encryptInMessage — never reused under a key.
            if (auto enc = usm::encryptInMessage(msg, m_engine.privKey, user.privProtocol, m_engine.salt); !enc) {
                co_return std::unexpected(QSnmpError::security(enc.error().text()));
            }
        }
        if (msg.securityLevel != SecurityLevel::NoAuthNoPriv)
            bytes = usm::encodeSigned(std::move(msg), m_engine.authKey, user.authProtocol);
        else
            bytes = msg.encode();
        if (!bytes)
            co_return std::unexpected(QSnmpError::fromDecode(bytes.error()));
        if (bytes->size() > m_engine.peerMaxMsgSize)
            co_return std::unexpected(QSnmpError::fromTransport(
                QSnmpTransportError{TransportErrorKind::MessageTooLarge,
                                    QStringLiteral("encoded message (%1 bytes) exceeds the peer's msgMaxSize (%2)")
                                        .arg(bytes->size())
                                        .arg(m_engine.peerMaxMsgSize),
                                    0}));

        auto raw =
            co_await m_transport.sendRequest(*bytes, m_config.target, msgId, m_config.retry, st, std::move(filter));
        if (!raw)
            co_return std::unexpected(QSnmpError::fromTransport(std::move(raw.error())));
        co_return std::move(*raw);
    }

    // Engine discovery (RFC 3414 §4), the engine ID check, and timeliness
    // sync (§2.3). Cached; cheap on every request after the first.
    //
    // The sync exchange starts over from discovery when its reply is a
    // Report from another engine, or when another request on this session
    // reset the engine state meanwhile (a refusal or a rediscovery) — rather
    // than finishing against an engine the session has dropped.
    // `syncRestarted` belongs to the calling request (requestV3) and allows
    // one such restart per request, however often the request comes back
    // here, so engines answering in turn cannot loop.
    QtCoroutine::QTask<SnmpResult<void>> ensureEngine(std::stop_token st, bool & syncRestarted) {
        const QSnmpV3User & user = *m_config.v3User;

        if (!m_engine.discovered) {
            // Step 1: noAuthNoPriv probe with an empty engineID; the
            // engine answers with an (unauthenticated, unsigned by
            // necessity) Report carrying usmStatsUnknownEngineIDs and its
            // snmpEngineID in the security parameters.
            V3Message probe;
            probe.msgId = m_transport.allocateRequestId();
            probe.reportable = true;
            ScopedPdu sp;
            sp.pdu.type = PduType::GetRequest;
            sp.pdu.requestId = m_transport.allocateRequestId();
            probe.scopedPduData = std::move(sp);

            auto raw = co_await exchangeV3(std::move(probe), {}, st);
            if (!raw)
                co_return std::unexpected(raw.error());
            const auto resp = V3Message::decode(*raw);
            if (!resp)
                co_return std::unexpected(QSnmpError::fromDecode(resp.error()));
            const ScopedPdu * rsp = resp->scopedPdu();
            if (rsp == nullptr || rsp->pdu.type != PduType::Report || resp->usm.engineId.isEmpty())
                co_return std::unexpected(QSnmpError::security(
                    QStringLiteral("engine discovery failed: expected a Report carrying the engine ID")));
            const QByteArray & discoveredId = resp->usm.engineId;

            // The engine ID check (setEngineIdCheck). Nothing derived from
            // discoveredId exists yet: no key is localized to it, and nothing
            // has been addressed to it but the probe above. A refusal leaves
            // the session undiscovered, so the next request probes and checks
            // again. The check is called in place, so state it keeps in
            // itself persists; the local reference keeps it alive should it
            // replace itself while running.
            if (const std::shared_ptr<const EngineIdCheck> check = m_engineIdCheck;
                check && (*check)(discoveredId) != EngineIdDecision::Allow) {
                m_engine.reset();
                co_return std::unexpected(QSnmpError::engineIdRefused(discoveredId));
            }

            // Nothing of a previous engine (clock, keys) carries over.
            if (m_engine.engineId != discoveredId)
                m_engine.reset();
            m_engine.engineId = discoveredId;
            m_engine.peerMaxMsgSize = std::min<qint64>(maxDatagramSize, resp->msgMaxSize);
            if (user.authProtocol != usm::AuthProtocol::None) {
                m_engine.authKey =
                    usm::localizedKeyFromPassword(user.authPassword, m_engine.engineId, user.authProtocol);
                if (user.privProtocol != usm::PrivProtocol::None)
                    m_engine.privKey =
                        usm::localizedKeyFromPassword(user.privPassword, m_engine.engineId, user.authProtocol);
            }
            m_engine.discovered = true;
            // Deliberately NOT adopting boots/time here: the discovery
            // Report is unauthenticated by necessity, and a spoofed clock
            // would poison our timeline (RFC 3414 §3.2.7b only updates
            // from authentic messages). The authenticated step-2 exchange
            // below is the only trusted clock source.
        }

        if (user.securityLevel != SecurityLevel::NoAuthNoPriv && !m_engine.timeSynced) {
            // Step 2: an authenticated request with boots/time = 0. The
            // engine answers with a SIGNED usmStatsNotInTimeWindows Report
            // (it knows the user key) carrying its real boots/time — or,
            // if its own boots is still 0, with a normal Response.
            const QByteArray syncedId = m_engine.engineId;
            V3Message sync;
            sync.msgId = m_transport.allocateRequestId();
            sync.reportable = true;
            sync.securityLevel = SecurityLevel::AuthNoPriv; // priv needs boots/time for the IV
            sync.usm.engineId = syncedId;
            sync.usm.userName = user.userName;
            ScopedPdu sp;
            sp.contextEngineId = syncedId;
            sp.contextName = m_config.contextName;
            sp.pdu.type = PduType::GetRequest;
            sp.pdu.requestId = m_transport.allocateRequestId();
            sync.scopedPduData = std::move(sp);

            auto raw = co_await exchangeV3(std::move(sync), v3AuthFilter(), st);
            if (!raw)
                co_return std::unexpected(raw.error());
            const auto resp = V3Message::decode(*raw);
            if (!resp)
                co_return std::unexpected(QSnmpError::fromDecode(resp.error()));
            const ScopedPdu * rsp = resp->scopedPdu();
            if (rsp == nullptr)
                co_return std::unexpected(
                    QSnmpError::security(QStringLiteral("time synchronization failed: unusable reply")));
            if (rsp->pdu.type == PduType::Report) {
                const auto stat = rsp->pdu.varbinds.isEmpty() ? std::optional<usm::UsmStat>{}
                                                              : usm::usmStatFromOid(rsp->pdu.varbinds.first().oid);
                if (fromAnotherEngine(*resp, stat, syncedId)) {
                    if (engineIs(syncedId))
                        m_engine.reset();
                    if (syncRestarted)
                        co_return std::unexpected(engineChangedAgain(resp->usm.engineId));
                    syncRestarted = true;
                    co_return co_await ensureEngine(st, syncRestarted); // rediscover, which runs the check
                }
                if (stat != usm::UsmStat::NotInTimeWindows)
                    co_return std::unexpected(reportError(stat));
            }
            if (!engineIs(syncedId)) {
                // The engine was dropped meanwhile: start over.
                if (syncRestarted)
                    co_return std::unexpected(engineChangedAgain());
                syncRestarted = true;
                co_return co_await ensureEngine(st, syncRestarted);
            }
            m_engine.boots = resp->usm.engineBoots;
            m_engine.timeBase = resp->usm.engineTime;
            m_engine.sinceSync.start();
            m_engine.timeSynced = true;
        }
        co_return {};
    }

    [[nodiscard]] static QSnmpError reportError(std::optional<usm::UsmStat> stat) {
        const QString name = [&] {
            if (!stat)
                return QStringLiteral("unrecognized Report-PDU");
            switch (*stat) {
            case usm::UsmStat::UnsupportedSecLevels:
                return QStringLiteral("usmStatsUnsupportedSecLevels");
            case usm::UsmStat::NotInTimeWindows:
                return QStringLiteral("usmStatsNotInTimeWindows");
            case usm::UsmStat::UnknownUserNames:
                return QStringLiteral("usmStatsUnknownUserNames");
            case usm::UsmStat::UnknownEngineIds:
                return QStringLiteral("usmStatsUnknownEngineIDs");
            case usm::UsmStat::WrongDigests:
                return QStringLiteral("usmStatsWrongDigests");
            case usm::UsmStat::DecryptionErrors:
                return QStringLiteral("usmStatsDecryptionErrors");
            }
            return QStringLiteral("usmStats?");
        }();
        return QSnmpError::security(QStringLiteral("engine reported %1").arg(name), stat);
    }

    // The v3 verb core: discovery/sync, build + protect + send, unwrap +
    // verify the reply, map Reports — with one automatic recovery for
    // NotInTimeWindows (resync) and one rediscovery, per RFC 3414 §3.2
    // step 7, for UnknownEngineIDs or a Report from another engine.
    //
    // Engine changes are bounded per request: one rediscovery here and one
    // restart of the time sync (ensureEngine), so at most three discoveries
    // and three engine ID checks, the first discovery included, before the
    // request fails with Kind::Mismatch.
    QtCoroutine::QTask<SnmpResult<QList<VarBind>>> requestV3(Pdu pdu, std::stop_token st) {
        const QSnmpV3User & user = *m_config.v3User;
        if (auto bad = user.validate())
            co_return std::unexpected(QSnmpError::security(*bad));

        bool resynced = false;
        bool rediscovered = false;
        bool syncRestarted = false;
        for (;;) {
            if (auto engine = co_await ensureEngine(st, syncRestarted); !engine)
                co_return std::unexpected(engine.error());

            V3Message msg;
            msg.msgId = m_transport.allocateRequestId();
            msg.reportable = true;
            msg.securityLevel = user.securityLevel;
            msg.usm.engineId = m_engine.engineId;
            msg.usm.engineBoots = m_engine.boots;
            msg.usm.engineTime = m_engine.estimatedTime();
            msg.usm.userName = user.userName;
            pdu.requestId = m_transport.allocateRequestId();
            msg.scopedPduData = ScopedPdu{m_engine.engineId, m_config.contextName, pdu};

            auto filter =
                user.securityLevel != SecurityLevel::NoAuthNoPriv ? v3AuthFilter() : QSnmpTransport::ResponseFilter{};
            // The reply is checked against the engine and decrypted with the
            // key this request was sent under, even if another request drops
            // the engine meanwhile.
            const QByteArray sentTo = m_engine.engineId;
            const QByteArray privKey = m_engine.privKey;
            auto raw = co_await exchangeV3(std::move(msg), std::move(filter), st);
            if (!raw)
                co_return std::unexpected(raw.error());
            auto resp = V3Message::decode(*raw);
            if (!resp)
                co_return std::unexpected(QSnmpError::fromDecode(resp.error()));
            if (resp->isEncrypted()) {
                if (auto dec = usm::decryptInMessage(*resp, privKey, user.privProtocol); !dec)
                    co_return std::unexpected(QSnmpError::security(dec.error().text(), usm::UsmStat::DecryptionErrors));
            }
            const ScopedPdu * sp = resp->scopedPdu();
            if (sp == nullptr)
                co_return std::unexpected(QSnmpError::mismatch(QStringLiteral("v3 reply carries no ScopedPDU")));

            if (sp->pdu.type == PduType::Report) {
                const auto stat = sp->pdu.varbinds.isEmpty() ? std::optional<usm::UsmStat>{}
                                                             : usm::usmStatFromOid(sp->pdu.varbinds.first().oid);
                if (fromAnotherEngine(*resp, stat, sentTo)) {
                    // Another engine answers at the target, whatever
                    // counter it reports: drop ours, rediscover (which runs
                    // the engine ID check) and retry once. The Report's own
                    // engine ID is not used; the probe's answer is.
                    if (rediscovered)
                        co_return std::unexpected(engineChangedAgain(resp->usm.engineId));
                    if (engineIs(sentTo))
                        m_engine.reset();
                    rediscovered = true;
                    continue;
                }
                if (stat == usm::UsmStat::NotInTimeWindows && !resynced) {
                    // Signed Report (the filter verified it): adopt the
                    // engine's clock and retry once — into that engine's
                    // state only. If another request dropped or replaced
                    // the engine meanwhile, the retry runs against the
                    // current state instead (as the time-sync step does).
                    if (engineIs(sentTo)) {
                        m_engine.boots = resp->usm.engineBoots;
                        m_engine.timeBase = resp->usm.engineTime;
                        m_engine.sinceSync.start();
                        m_engine.timeSynced = true;
                    }
                    resynced = true;
                    continue;
                }
                if (stat == usm::UsmStat::UnknownEngineIds && !rediscovered) {
                    // Engine restarted with a new identity (or another
                    // engine answers at this address): rediscover, which
                    // runs the engine ID check again.
                    if (engineIs(sentTo))
                        m_engine.reset();
                    rediscovered = true;
                    continue;
                }
                co_return std::unexpected(reportError(stat));
            }

            if (sp->pdu.type != PduType::Response)
                co_return std::unexpected(QSnmpError::mismatch(
                    QStringLiteral("expected a Response-PDU, got PDU type %1").arg(static_cast<int>(sp->pdu.type))));
            if (sp->pdu.requestId != pdu.requestId)
                co_return std::unexpected(
                    QSnmpError::mismatch(QStringLiteral("response request-id %1 does not echo request %2")
                                             .arg(sp->pdu.requestId)
                                             .arg(pdu.requestId)));

            // Verified responses keep our view of the engine fresh — the
            // view of the engine that answered, if the session still has it.
            if (engineIs(sentTo)) {
                if (user.securityLevel != SecurityLevel::NoAuthNoPriv)
                    m_engine.updateTimeline(resp->usm);
                m_engine.peerMaxMsgSize = std::min<qint64>(maxDatagramSize, resp->msgMaxSize);
            }

            Pdu response = sp->pdu;
            co_return takeResult(response, pdu);
        }
    }

    QSnmpSessionConfig m_config;
    QSnmpTransport m_transport;
    QElapsedTimer m_uptime;
    V3EngineState m_engine;
    std::shared_ptr<const EngineIdCheck> m_engineIdCheck; // shared so a running check survives its replacement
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
//
// TODO: QtCoroutine grew QSignalStream (lossless co_await loops over
// repeating signals) after this was written — investigate replacing the
// pull-queue/next() plumbing here and in QSnmpDatagramListener with it.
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
