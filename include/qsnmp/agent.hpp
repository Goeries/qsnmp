// qsnmp/agent.hpp — the SNMP Agent engine (command responder + notification
// originator) for SNMPv1 and SNMPv2c.
//
//  - QSnmpMibRegistry: ordered MIB instance registry. Exact get and
//    lexicographic successor (RFC 3416 §4.2.2.1) fall out of the ordered map
//    directly: qsnmp::Oid's operator<=> is arc-lexicographic, which IS the
//    MIB traversal order. Values are static, callback-backed, or
//    coroutine-backed; writable entries carry two-phase Set handlers.
//  - QSnmpAgent: serves GetRequest / GetNextRequest / GetBulkRequest /
//    SetRequest per RFC 3416 §4.2 (v2c) and RFC 1157 §4.1 (v1), with the
//    v1/v2c coexistence rules of RFC 3584 (Counter64 invisibility, exception
//    and error-status translation). Emits SNMPv2-Trap, v1 Trap-PDU
//    (RFC 3584 §3.2 translation) and InformRequest (confirmed, retransmitted
//    via QSnmpTransport).
//
// Requests are served strictly one at a time, in arrival order; bursts wait
// in the listener's bounded FIFO (QSnmpAgentConfig::queueDepth). Responses
// originate from the bound port. Notifications use a second, ephemeral
// socket, so inform acknowledgments never mix with incoming requests.
//
// THREAD AFFINITY: single-thread-affine like the rest of qsnmp — create and
// use an agent (including its registry) on one thread with a running event
// loop. MIB readers run on that thread; coroutine-backed readers may suspend,
// during which the registry may be mutated (the engine never holds registry
// iterators across a suspension — traversal re-seeks by OID cursor).
//
// Ratified protocol interpretations implemented here (docs/compliance.md):
//   RAT-1  GET-miss: noSuchInstance when the name is related to a registered
//          instance by strict prefix in either direction, else noSuchObject.
//   RAT-2  GetBulk responses never carry tooBig: bindings are trimmed to the
//          local maximum message size, possibly to zero, with noError.
//   RAT-3  v1 never generates readOnly(4); v1 error responses echo the
//          request varbind list; Counter64 is invisible to v1.
//   DEV-1  v1 tooBig responses use EMPTY variable-bindings and error-index 0
//          (deviation from RFC 1157 §4.1.2(3) "identical form"; the echoed
//          list is frequently itself too big — the flaw RFC 3416 fixed).
#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <expected>
#include <functional>
#include <map>
#include <optional>
#include <stop_token>
#include <utility>
#include <variant>
#include <vector>

#include <QtCore/QByteArray>
#include <QtCore/QElapsedTimer>
#include <QtCore/QList>
#include <QtCore/QString>
#include <QtNetwork/QHostAddress>
#include <QtNetwork/QNetworkDatagram>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>

#include <qsnmp/engineidentity.hpp>
#include <qsnmp/message.hpp>
#include <qsnmp/oid.hpp>
#include <qsnmp/transport.hpp>
#include <qsnmp/usm.hpp>
#include <qsnmp/v3message.hpp>
#include <qsnmp/value.hpp>

namespace qsnmp {

// ------------------------------------------------------------------
// QSnmpMibRegistry — ordered MIB instance registry
// ------------------------------------------------------------------
//
// Maps instance OIDs (e.g. sysDescr.0 = 1.3.6.1.2.1.1.1.0) to value sources.
// Conceptual tables are registered one instance per row-column; traversal
// order is the map order. Not thread-safe by design (see thread affinity
// above); mutating it between requests — or from a suspended coroutine
// reader — is supported.
class QSnmpMibRegistry {
public:
    // Cheap, synchronous read (called on the agent thread per request).
    using SyncReader = std::function<Value()>;
    // Coroutine-backed read; the engine awaits it (bounded by
    // QSnmpAgentConfig::readerTimeout). A throwing or timed-out reader
    // produces genErr at the failed binding.
    using AsyncReader = std::function<QtCoroutine::QTask<Value>()>;

    // Two-phase SetRequest support (RFC 3416 §4.2.5). Phase 1 validates every
    // binding before phase 2 commits any of them.
    struct WriteHandler {
        // Pre-checked by the engine before test(): a Set value of a different
        // Value::Type fails with wrongType. Leave empty to accept any type.
        std::optional<Value::Type> expectedType;
        // Phase 1. Return the precise RFC 3416 §4.2.5 status on failure:
        // wrongLength, wrongValue, inconsistentValue, resourceUnavailable,
        // noCreation, inconsistentName... A returned noError and any thrown
        // exception map to genErr. Optional.
        std::function<std::expected<void, ErrorStatus>(const Value &)> test;
        // Phase 2. false (or a throw) fails the Set with commitFailed; the
        // engine then undoes the bindings committed before it. Required.
        std::function<bool(const Value &)> commit;
        // Rolls back a successful commit() when a later binding's commit
        // fails. Optional — but without it such a rollback reports undoFailed.
        std::function<bool()> undo;
    };

    // A self-contained snapshot of one registration; safe to hold across
    // coroutine suspensions and registry mutations.
    struct Entry {
        std::variant<Value, SyncReader, AsyncReader> source;
        std::optional<WriteHandler> write;
        bool writableStatic = false;
    };

    // --- registration ---------------------------------------------------- //

    // Static read-only value.
    void insert(const Oid & instance, Value value) {
        m_map.insert_or_assign(instance, Entry{std::move(value), std::nullopt, false});
    }
    // Static read-write value: Set replaces the stored value. The replacement
    // must have the stored Value::Type (else wrongType); a Null initial value
    // accepts any first assignment.
    void insertWritable(const Oid & instance, Value initial) {
        m_map.insert_or_assign(instance, Entry{std::move(initial), std::nullopt, true});
    }
    // Dynamic read-only values.
    void insert(const Oid & instance, SyncReader reader) {
        m_map.insert_or_assign(instance, Entry{std::move(reader), std::nullopt, false});
    }
    void insert(const Oid & instance, AsyncReader reader) {
        m_map.insert_or_assign(instance, Entry{std::move(reader), std::nullopt, false});
    }
    // Dynamic read-write values.
    void insert(const Oid & instance, SyncReader reader, WriteHandler write) {
        m_map.insert_or_assign(instance, Entry{std::move(reader), std::move(write), false});
    }
    void insert(const Oid & instance, AsyncReader reader, WriteHandler write) {
        m_map.insert_or_assign(instance, Entry{std::move(reader), std::move(write), false});
    }

    bool remove(const Oid & instance) {
        return m_map.erase(instance) > 0;
    }
    void clear() {
        m_map.clear();
    }
    [[nodiscard]] bool contains(const Oid & instance) const {
        return m_map.contains(instance);
    }
    [[nodiscard]] qsizetype size() const {
        return static_cast<qsizetype>(m_map.size());
    }
    [[nodiscard]] bool isEmpty() const {
        return m_map.empty();
    }

    // Current value of a static (insert/insertWritable) registration.
    [[nodiscard]] std::optional<Value> staticValue(const Oid & instance) const {
        const auto it = m_map.find(instance);
        if (it == m_map.end())
            return std::nullopt;
        if (const auto * v = std::get_if<Value>(&it->second.source))
            return *v;
        return std::nullopt;
    }
    // Replaces the stored value of a static registration (also the engine's
    // commit path for insertWritable entries). false if the instance is
    // missing or not static.
    bool setStaticValue(const Oid & instance, Value value) {
        const auto it = m_map.find(instance);
        if (it == m_map.end() || !std::holds_alternative<Value>(it->second.source))
            return false;
        it->second.source = std::move(value);
        return true;
    }

    // --- engine queries ---------------------------------------------------- //

    // Exact match (RFC 3416 §4.2.1 rule 1).
    [[nodiscard]] std::optional<Entry> find(const Oid & instance) const {
        const auto it = m_map.find(instance);
        if (it == m_map.end())
            return std::nullopt;
        return it->second;
    }

    // First registered instance strictly after `after` in MIB order
    // (RFC 3416 §4.2.2 rule 1); the requested name itself is excluded.
    [[nodiscard]] std::optional<std::pair<Oid, Entry>> next(const Oid & after) const {
        const auto it = m_map.upper_bound(after);
        if (it == m_map.end())
            return std::nullopt;
        return std::pair{it->first, it->second};
    }

    // RAT-1: is `name` related to a registered instance by strict prefix in
    // either direction? Distinguishes noSuchInstance from noSuchObject for a
    // name that find() missed.
    [[nodiscard]] bool hasPrefixRelation(const Oid & name) const {
        const auto it = m_map.lower_bound(name);
        if (it != m_map.end() && it->first.startsWith(name))
            return true; // name is a prefix of a registered instance
        for (Oid p = name.parent(); !p.isEmpty(); p = p.parent()) {
            if (m_map.contains(p))
                return true; // a registered instance is a prefix of name
        }
        return false;
    }

private:
    std::map<Oid, Entry> m_map;
};

// ------------------------------------------------------------------
// Agent configuration
// ------------------------------------------------------------------

// One USM user served by the agent (the authoritative side of RFC 3414).
// Keys are either given pre-localized (the *KeyLocalized fields, which take
// precedence) or derived from passwords against the agent's engine ID at
// start() — note password-derived keys therefore change with the engine
// identity (ephemeral mode regenerates it per process).
struct QSnmpV3AgentUser {
    QByteArray userName; // 1..32 octets

    usm::AuthProtocol authProtocol = usm::AuthProtocol::None;
    QByteArray authPassword;
    QByteArray authKeyLocalized;

    usm::PrivProtocol privProtocol = usm::PrivProtocol::None;
    QByteArray privPassword;
    QByteArray privKeyLocalized;

    // VACM is out of scope; this is the whole v3 access model for now:
    // authenticated users may read, and may write when allowWrite is set.
    bool allowWrite = true;

    // Minimum securityLevel this user's requests must carry. Defaults
    // (nullopt) to the level implied by the configured protocols — priv
    // keys demand authPriv, auth-only demands authNoPriv — so configuring
    // keys can never be downgraded away by an attacker omitting the flags.
    // Set explicitly to relax (e.g. allow authNoPriv from an authPriv user).
    std::optional<SecurityLevel> minimumSecurityLevel;

    [[nodiscard]] SecurityLevel capability() const {
        if (privProtocol != usm::PrivProtocol::None)
            return SecurityLevel::AuthPriv;
        if (authProtocol != usm::AuthProtocol::None)
            return SecurityLevel::AuthNoPriv;
        return SecurityLevel::NoAuthNoPriv;
    }
    [[nodiscard]] SecurityLevel requiredLevel() const {
        return minimumSecurityLevel.value_or(capability());
    }
};

struct QSnmpAgentConfig {
    QHostAddress address = QHostAddress::AnyIPv4;
    quint16 port = 161; // 0 = ephemeral (tests; read localPort() after start)

    // Community-based access control. A community in writeCommunities also
    // grants read access. Unknown communities are dropped silently (plus the
    // authentication-failure handler, RFC 1157 §4.1).
    QList<QByteArray> readCommunities = {QByteArrayLiteral("public")};
    QList<QByteArray> writeCommunities;

    // Local maximum message size ("local constraint" in RFC 3416 §4.2):
    // responses above it become tooBig (Get/GetNext/Set) or are trimmed
    // (GetBulk). Clamped to [minimumMessageSize, maxDatagramSize].
    qsizetype maxMessageSize = maxDatagramSize;

    // Listener FIFO bound while the engine is busy (0 = unbounded;
    // drop-oldest, see QSnmpDatagramListener::setBufferLimit).
    qsizetype queueDepth = 128;

    // Watchdog for coroutine-backed MIB readers; a reader that exceeds it
    // produces genErr at the failed binding. Zero disables the watchdog.
    std::chrono::milliseconds readerTimeout{5000};

    // agent-addr for emitted v1 Trap-PDUs (RFC 3584 §3.2 rule 2). When null,
    // the listener's concrete IPv4 bound address is used, else 0.0.0.0.
    QHostAddress agentAddress;

    // Bind address of the lazily-created notification socket.
    QHostAddress notifyBindAddress = QHostAddress::AnyIPv4;

    // --- SNMPv3 (USM, the agent as the authoritative engine) -------------- //

    // Users served over v3. Empty list = v3 datagrams are silently dropped
    // (the v1/v2c-only agent behaves exactly as before).
    QList<QSnmpV3AgentUser> v3Users;

    // Engine identity persistence (RFC 3411 §5 / RFC 3414 §2.2), wired
    // through QSnmpEngineIdentity. Both unset (the default) = ephemeral
    // mode: fresh identity + boots=1 per process (identity and boots
    // persist together or not at all). With callbacks set, start() REFUSES
    // to run if save fails — an unsaved boots counter breaks v3 replay
    // protection. See QSnmpEngineIdentity::startWithFile for a ready-made
    // file backend.
    QSnmpEngineIdentity::Load loadEngineState;
    QSnmpEngineIdentity::Save saveEngineState;

    // Used in generated engine IDs. The default is the RFC 5612
    // documentation PEN — real deployments SET THEIR OWN enterprise number.
    quint32 enterpriseNumber = examplePenNumber;
};

// One notification destination.
struct QSnmpTrapTarget {
    Endpoint endpoint; // conventionally port 162
    QByteArray community = QByteArrayLiteral("public");
    Version version = Version::V2c;
};

// Convenience MIB-II system group (enableSystemGroup): sysContact, sysName
// and sysLocation are registered writable (read-write in RFC 3418).
struct QSnmpSystemGroup {
    QByteArray descr; // sysDescr.0
    Oid objectId;     // sysObjectID.0 (empty -> 1.3.6.1.4.1)
    QByteArray contact;
    QByteArray name;
    QByteArray location;
};

struct QSnmpAgentStats {
    quint64 received = 0;               // datagrams handed to the engine
    quint64 responded = 0;              // responses transmitted (includes tooBig)
    quint64 silentDrops = 0;            // RFC discard cases: undecodable, ill-formed,
                                        // non-request PDUs, unencodable responses
    quint64 authenticationFailures = 0; // unknown community
    quint64 tooBigResponses = 0;
    quint64 trapsSent = 0;
    quint64 informsSent = 0; // informs attempted (acks are the caller's result)

    // RFC 3414 §5 usmStats counters, indexed by usm::UsmStat; each is also
    // the value carried in the corresponding Report-PDU varbind.
    std::array<quint32, 6> usmStats{};

    [[nodiscard]] quint32 usmStat(usm::UsmStat stat) const {
        return usmStats[static_cast<std::size_t>(stat)];
    }
};

// Why a notification could not be sent (or confirmed).
struct QSnmpNotifyError {
    enum class Kind : quint8 {
        InvalidArgument,   // e.g. Counter64 in a v1 trap, inform to a v1 target
        EncodeFailed,      // message failed validate()/BER encoding
        SendFailed,        // socket-level failure
        Transport,         // inform: timeout/cancellation (see transport)
        RemoteError,       // inform: Response with non-zero error-status
        MalformedResponse, // inform: acknowledgment did not parse as a Response
    };

    Kind kind{};
    QString detail;
    std::optional<QSnmpTransportError> transport; // Kind::Transport
    std::optional<ErrorStatus> remoteStatus;      // Kind::RemoteError
};

// ------------------------------------------------------------------
// QSnmpAgent
// ------------------------------------------------------------------

class QSnmpAgent {
public:
    explicit QSnmpAgent(QSnmpAgentConfig config = {})
        : m_config(std::move(config)) {
        m_config.maxMessageSize = std::clamp(m_config.maxMessageSize, minimumMessageSize, maxDatagramSize);
        m_upTime.start();
    }

    QSnmpAgent(const QSnmpAgent &) = delete;
    QSnmpAgent & operator=(const QSnmpAgent &) = delete;

    ~QSnmpAgent() {
        stop();
        // m_serveTask (declared last) is destroyed first, unwinding any
        // suspended handler while the listener and registry are still alive.
    }

    [[nodiscard]] QSnmpMibRegistry & mib() {
        return m_mib;
    }
    [[nodiscard]] const QSnmpMibRegistry & mib() const {
        return m_mib;
    }
    [[nodiscard]] const QSnmpAgentConfig & config() const {
        return m_config;
    }
    [[nodiscard]] const QSnmpAgentStats & stats() const {
        return m_stats;
    }
    [[nodiscard]] quint16 localPort() const {
        return m_listener.localPort();
    }
    // Time since agent construction in TimeTicks (10ms units); wraps at
    // ~497 days like sysUpTime. Also the timestamp source for notifications.
    [[nodiscard]] quint32 upTimeTicks() const {
        return static_cast<quint32>(m_upTime.elapsed() / 10);
    }
    // True from start() until the serve loop settles after stop().
    [[nodiscard]] bool isRunning() const {
        return m_running;
    }

    // The live v3 engine identity (established by start() when v3 users are
    // configured); nullptr before that or on a v1/v2c-only agent. Mutable
    // access because engineTime() advances the §2.2 rollover state.
    [[nodiscard]] QSnmpEngineIdentity * engineIdentity() {
        return m_engine ? &*m_engine : nullptr;
    }

    // Called (synchronously, on the agent thread) for every request carrying
    // an unknown community, after the silent drop — the hook for emitting
    // authenticationFailure traps if desired (their emission must be
    // suppressible per RFC 1157 §4.1.6.5, so qsnmp leaves it to the caller).
    void setAuthenticationFailureHandler(std::function<void(const Endpoint &, const QByteArray & community)> h) {
        m_authFailureHandler = std::move(h);
    }

    // Binds (unless already bound), establishes the v3 engine identity when
    // v3 users are configured, and launches the serve loop.
    std::expected<void, QString> start() {
        if (m_running)
            return std::unexpected(QStringLiteral("agent is already running"));
        if (!m_config.v3Users.isEmpty()) {
            if (auto v3 = initializeV3(); !v3)
                return v3;
        }
        if (!m_listener.isBound()) {
            if (auto bound = m_listener.bind(m_config.address, m_config.port); !bound)
                return std::unexpected(bound.error());
            m_listener.setBufferLimit(m_config.queueDepth);
        }
        m_stop = {};
        m_running = true;
        m_serveTask.emplace(serveLoop(m_stop.get_token()));
        return {};
    }

    // Requests the serve loop to stop; it settles through the event loop
    // (isRunning() flips once it has). Restart with start() afterwards.
    void stop() {
        m_stop.request_stop();
    }

    void enableSystemGroup(const QSnmpSystemGroup & sys) {
        m_mib.insert(Oid{1, 3, 6, 1, 2, 1, 1, 1, 0}, Value::octetString(sys.descr));
        m_mib.insert(Oid{1, 3, 6, 1, 2, 1, 1, 2, 0},
                     Value::oid(sys.objectId.isEmpty() ? Oid{1, 3, 6, 1, 4, 1} : sys.objectId));
        m_mib.insert(Oid{1, 3, 6, 1, 2, 1, 1, 3, 0},
                     QSnmpMibRegistry::SyncReader([this] { return Value::timeTicks(upTimeTicks()); }));
        m_mib.insertWritable(Oid{1, 3, 6, 1, 2, 1, 1, 4, 0}, Value::octetString(sys.contact));
        m_mib.insertWritable(Oid{1, 3, 6, 1, 2, 1, 1, 5, 0}, Value::octetString(sys.name));
        m_mib.insertWritable(Oid{1, 3, 6, 1, 2, 1, 1, 6, 0}, Value::octetString(sys.location));
    }

    // --- notifications ----------------------------------------------------- //
    //
    // All notifications leave through a lazily-created second socket on an
    // ephemeral port (so inform acknowledgments never mix with requests).
    // `objects` must NOT include sysUpTime.0 / snmpTrapOID.0 — the engine
    // prepends them for v2c notifications (RFC 3416 §4.2.6/§4.2.7).

    // v2c target: SNMPv2-Trap. v1 target: Trap-PDU translated per RFC 3584
    // §3.2 — standard snmpTraps OIDs map to generic-trap 0..5 (enterprise
    // from a snmpTrapEnterprise.0 object if supplied, else snmpTraps);
    // anything else is enterpriseSpecific with the enterprise derived from
    // the trap OID and specific-trap from its last sub-identifier. Counter64
    // objects make a v1 trap unrepresentable -> InvalidArgument.
    std::expected<void, QSnmpNotifyError> sendTrap(const QSnmpTrapTarget & target, const Oid & trapOid,
                                                   const QList<VarBind> & objects = {}) {
        if (target.version == Version::V1)
            return sendTrapV1Translated(target, trapOid, objects);

        auto transport = notifyTransport();
        if (!transport)
            return std::unexpected(QSnmpNotifyError{QSnmpNotifyError::Kind::SendFailed, transport.error(), {}, {}});

        Pdu pdu;
        pdu.type = PduType::TrapV2;
        pdu.requestId = (*transport)->allocateRequestId();
        pdu.varbinds = notificationBindings(trapOid, objects);
        return transmitNotification(Message{target.version, target.community, std::move(pdu)}, target.endpoint);
    }

    // Direct v1 form for callers who think in RFC 1157 terms.
    std::expected<void, QSnmpNotifyError> sendTrapV1(const QSnmpTrapTarget & target, const Oid & enterprise,
                                                     GenericTrap genericTrap, qint32 specificTrap,
                                                     const QList<VarBind> & objects = {}) {
        TrapPduV1 trap;
        trap.enterprise = enterprise;
        trap.agentAddr = v1AgentAddress();
        trap.genericTrap = genericTrap;
        trap.specificTrap = specificTrap;
        trap.timeStamp = upTimeTicks();
        trap.varbinds = objects;
        return transmitNotification(Message{Version::V1, target.community, std::move(trap)}, target.endpoint);
    }

    // Confirmed notification (RFC 3416 §4.2.7): sends an InformRequest and
    // retransmits per `policy` until a Response echoes the request-id or the
    // attempts are exhausted. v2c only (RFC 3584 §4.3.2). The agent must
    // outlive the returned task.
    QtCoroutine::QTask<std::expected<void, QSnmpNotifyError>> sendInform(QSnmpTrapTarget target, Oid trapOid,
                                                                         QList<VarBind> objects = {},
                                                                         QSnmpRetryPolicy policy = {},
                                                                         std::stop_token st = {}) {
        using Err = QSnmpNotifyError;
        if (target.version != Version::V2c)
            co_return std::unexpected(Err{Err::Kind::InvalidArgument,
                                          QStringLiteral("InformRequest requires SNMPv2c (RFC 3584 §4.3.2)"),
                                          {},
                                          {}});
        auto transport = notifyTransport();
        if (!transport)
            co_return std::unexpected(Err{Err::Kind::SendFailed, transport.error(), {}, {}});

        Pdu pdu;
        pdu.type = PduType::InformRequest;
        pdu.requestId = (*transport)->allocateRequestId();
        pdu.varbinds = notificationBindings(trapOid, objects);
        const qint32 requestId = pdu.requestId;

        const Message msg{target.version, target.community, std::move(pdu)};
        auto encoded = msg.encode();
        if (!encoded)
            co_return std::unexpected(Err{Err::Kind::EncodeFailed, encoded.error().text(), {}, {}});

        ++m_stats.informsSent;
        auto response =
            co_await (*transport)->sendRequest(std::move(*encoded), target.endpoint, requestId, policy, std::move(st));
        if (!response)
            co_return std::unexpected(Err{Err::Kind::Transport, response.error().detail, response.error(), {}});

        auto ack = Message::decode(*response);
        const Pdu * ackPdu = ack ? std::get_if<Pdu>(&ack->pdu) : nullptr;
        if (!ackPdu || ackPdu->type != PduType::Response)
            co_return std::unexpected(Err{
                Err::Kind::MalformedResponse, QStringLiteral("inform acknowledgment is not a Response-PDU"), {}, {}});
        if (ackPdu->errorStatus != ErrorStatus::NoError)
            co_return std::unexpected(Err{Err::Kind::RemoteError,
                                          QStringLiteral("inform receiver answered with error-status %1")
                                              .arg(static_cast<qint32>(ackPdu->errorStatus)),
                                          {},
                                          ackPdu->errorStatus});
        co_return {};
    }

private:
    // --- serve loop ---------------------------------------------------------- //

    QtCoroutine::QTask<void> serveLoop(std::stop_token st) {
        for (;;) {
            auto datagram = co_await m_listener.next(st);
            if (!datagram)
                break; // cancelled (stop()) or listener gone
            try {
                co_await handleDatagram(std::move(*datagram));
            } catch (...) {
                ++m_stats.silentDrops; // a handler must never kill the loop
            }
        }
        m_running = false;
    }

    QtCoroutine::QTask<void> handleDatagram(QNetworkDatagram datagram) {
        ++m_stats.received;
        const Endpoint peer{datagram.senderAddress(), static_cast<quint16>(datagram.senderPort())};

        // SNMPv3 routing: peekMsgId answers only for version-3 envelopes.
        // Without configured v3 users such datagrams fall through to the
        // community decode below, fail it, and drop — the pre-v3 behavior.
        if (!m_v3Users.empty() && peekMsgId(datagram.data())) {
            co_await handleV3Datagram(std::move(datagram), peer);
            co_return;
        }

        // Wrapper/PDU decode failure: no response (RFC 1157 §4.1 rule 1,
        // RFC 3412 §4.2.2 — the snmpInASNParseErrs cases).
        auto decoded = Message::decode(datagram.data());
        if (!decoded) {
            ++m_stats.silentDrops;
            co_return;
        }
        Message & msg = *decoded;
        const Pdu * req = std::get_if<Pdu>(&msg.pdu);
        if (!req) { // an inbound v1 Trap-PDU is not a request
            ++m_stats.silentDrops;
            co_return;
        }

        const bool v1 = msg.version == Version::V1;
        switch (req->type) {
        case PduType::GetRequest:
        case PduType::GetNextRequest:
        case PduType::SetRequest:
            break;
        case PduType::GetBulkRequest:
            if (v1) { // [5] is not an RFC 1157 PDU: ill-formed v1 message
                ++m_stats.silentDrops;
                co_return;
            }
            break;
        default: // Response / InformRequest / TrapV2 / Report: not served here
            ++m_stats.silentDrops;
            co_return;
        }

        if (v1) {
            // A v1 packet carrying a Counter64 value is ill-formed; a response
            // would echo the offending binding (RFC 3584 §4.2.2.1, RAT-3).
            for (const VarBind & vb : req->varbinds) {
                if (vb.value.type() == Value::Type::Counter64) {
                    ++m_stats.silentDrops;
                    co_return;
                }
            }
        }

        // RB-6 (task #14): names violating the SMI ObjectName limits (more
        // than 128 sub-identifiers, or one above 2^32-1, RFC 3416 §4.1) make
        // the message invalid SNMP — silently drop, parse-error path. This
        // also lives in Message::validate() for the encode side; once codec
        // settles #6 the decode-side placement can migrate there too.
        for (const VarBind & vb : req->varbinds) {
            if (!vb.oid.withinSmiLimits()) {
                ++m_stats.silentDrops;
                co_return;
            }
        }

        const bool canWrite = m_config.writeCommunities.contains(msg.community);
        const bool canRead = canWrite || m_config.readCommunities.contains(msg.community);
        if (!canRead) {
            ++m_stats.authenticationFailures;
            if (m_authFailureHandler)
                m_authFailureHandler(peer, msg.community);
            co_return; // RFC 1157 §4.1: discard; trap emission is the caller's call
        }

        // X.660-invalid names (e.g. the 1-arc OID "1") work as GetNext/GetBulk
        // cursors, but Get/Set responses must echo them and the BER encoder
        // rightly refuses — drop those (no compliant response exists).
        if (req->type == PduType::GetRequest || req->type == PduType::SetRequest) {
            for (const VarBind & vb : req->varbinds) {
                if (!vb.oid.isValid()) {
                    ++m_stats.silentDrops;
                    co_return;
                }
            }
        }

        if (req->type == PduType::GetBulkRequest) {
            Pdu resp = co_await processGetBulk(*req);
            sendBulkResponse(std::move(resp), msg.community, peer);
            co_return;
        }

        Pdu resp;
        if (req->type == PduType::GetRequest) {
            resp = co_await processGet(*req);
        } else if (req->type == PduType::GetNextRequest) {
            resp = co_await processGetNext(*req, /*skipCounter64=*/v1);
        } else { // SetRequest: response-size pre-check first (RFC 3416 §4.2.5)
            if (setWouldExceedLimit(*req, msg.version, msg.community)) {
                sendResponse(tooBigPdu(req->requestId), msg.version, msg.community, peer);
                co_return;
            }
            resp = processSet(*req, canWrite);
        }
        if (v1)
            translateToV1(resp, *req);
        sendResponse(std::move(resp), msg.version, msg.community, peer);
    }

    // --- PDU processing (v2c semantics; v1 translation happens after) ------- //

    static Pdu responseSkeleton(const Pdu & req) {
        Pdu resp;
        resp.type = PduType::Response;
        resp.requestId = req.requestId; // RFC 3416 §4.1: always echoed
        return resp;
    }

    // RFC 3416 §4.2.x re-format rule: error responses carry the request's
    // varbind list, the failing status and the 1-based failing index.
    static Pdu errorEcho(const Pdu & req, ErrorStatus status, qsizetype index) {
        Pdu resp = responseSkeleton(req);
        resp.errorStatus = status;
        resp.errorIndex = static_cast<qint32>(index);
        resp.varbinds = req.varbinds;
        return resp;
    }

    // tooBig responses carry EMPTY bindings and error-index 0 in both
    // versions (RFC 3416 §4.2.1; DEV-1 for v1).
    static Pdu tooBigPdu(qint32 requestId) {
        Pdu resp;
        resp.type = PduType::Response;
        resp.requestId = requestId;
        resp.errorStatus = ErrorStatus::TooBig;
        resp.errorIndex = 0;
        return resp;
    }

    QtCoroutine::QTask<Pdu> processGet(Pdu req) {
        Pdu resp = responseSkeleton(req);
        for (qsizetype i = 0; i < req.varbinds.size(); ++i) {
            const Oid & name = req.varbinds[i].oid;
            auto entry = m_mib.find(name);
            if (!entry) { // RFC 3416 §4.2.1 rules 2/3, classified per RAT-1
                resp.varbinds.append(
                    VarBind{name, m_mib.hasPrefixRelation(name) ? Value::noSuchInstance() : Value::noSuchObject()});
                continue;
            }
            auto value = co_await readSource(std::move(entry->source));
            if (!value)
                co_return errorEcho(req, ErrorStatus::GenErr, i + 1); // §4.2.1 "fails for a reason other than"
            resp.varbinds.append(VarBind{name, std::move(*value)});
        }
        co_return resp;
    }

    QtCoroutine::QTask<Pdu> processGetNext(Pdu req, bool skipCounter64) {
        Pdu resp = responseSkeleton(req);
        for (qsizetype i = 0; i < req.varbinds.size(); ++i) {
            auto vb = co_await nextAccessible(req.varbinds[i].oid, skipCounter64);
            if (!vb)
                co_return errorEcho(req, ErrorStatus::GenErr, i + 1);
            resp.varbinds.append(std::move(*vb));
        }
        co_return resp;
    }

    QtCoroutine::QTask<Pdu> processGetBulk(Pdu req) {
        Pdu resp = responseSkeleton(req);
        const qsizetype total = req.varbinds.size();
        // RFC 3416 §4.2.3: N = min(non-repeaters, |bindings|), M = max-
        // repetitions, R = |bindings| - N; negatives are treated as zero.
        const qsizetype n = std::clamp<qsizetype>(req.nonRepeaters, 0, total);
        const qint64 m = std::max<qint32>(req.maxRepetitions, 0);
        const qsizetype r = total - n;

        for (qsizetype i = 0; i < n; ++i) { // one successor per non-repeater
            auto vb = co_await nextAccessible(req.varbinds[i].oid, false);
            if (!vb)
                co_return errorEcho(req, ErrorStatus::GenErr, i + 1);
            resp.varbinds.append(std::move(*vb));
        }
        if (r == 0 || m == 0)
            co_return resp;

        QList<Oid> cursors; // last successor reached, per repeater
        cursors.reserve(r);
        for (qsizetype j = 0; j < r; ++j)
            cursors.append(req.varbinds[n + j].oid);

        // Producing bindings the size-trim is certain to discard is wasted
        // work (and with a huge M, a DoS) — stop once a generous estimate
        // exceeds the limit; §4.2.3 reasons (1)/(3) permit the shortfall and
        // sendBulkResponse() computes the exact cut.
        qsizetype estimate = 64; // message + PDU framing
        for (const VarBind & vb : resp.varbinds)
            estimate += approxVarBindSize(vb);

        for (qint64 round = 0; round < m; ++round) {
            bool allEndOfView = true;
            for (qsizetype j = 0; j < r; ++j) {
                auto vb = co_await nextAccessible(cursors[j], false);
                if (!vb) // genErr indexes the ORIGINAL request binding (§4.2.3)
                    co_return errorEcho(req, ErrorStatus::GenErr, n + j + 1);
                if (vb->value.type() != Value::Type::EndOfMibView) {
                    allEndOfView = false;
                    cursors[j] = vb->oid;
                }
                estimate += approxVarBindSize(*vb);
                resp.varbinds.append(std::move(*vb));
            }
            if (allEndOfView) // §4.2.3 truncation reason (2)
                break;
            if (estimate > m_config.maxMessageSize + 512)
                break;
        }
        co_return resp;
    }

    // One lexicographic-successor step (RFC 3416 §4.2.2 rules 1/2). Returns
    // the located (name, value); an endOfMibView binding named after `from`
    // when no successor remains (== the request name on the first step, the
    // last successor on GetBulk iterations — both per §4.2.2/§4.2.3); nullopt
    // when a reader failed (genErr). Never holds registry iterators across a
    // suspension: each step re-seeks by OID, so coroutine readers may mutate
    // the registry while this walk is suspended.
    QtCoroutine::QTask<std::optional<VarBind>> nextAccessible(Oid from, bool skipCounter64) {
        Oid cursor = from;
        for (;;) {
            auto successor = m_mib.next(cursor);
            if (!successor)
                co_return VarBind{std::move(from), Value::endOfMibView()};
            auto [name, entry] = std::move(*successor);
            auto value = co_await readSource(std::move(entry.source));
            if (!value)
                co_return std::nullopt;
            if (skipCounter64 && value->type() == Value::Type::Counter64) {
                cursor = std::move(name); // invisible to v1 (RFC 3584 §4.2.2.1)
                continue;
            }
            co_return VarBind{std::move(name), std::move(*value)};
        }
    }

    // Resolves a registration's value. nullopt -> genErr at that binding
    // (reader threw, or a coroutine reader exceeded readerTimeout).
    QtCoroutine::QTask<std::optional<Value>>
    readSource(std::variant<Value, QSnmpMibRegistry::SyncReader, QSnmpMibRegistry::AsyncReader> source) {
        try {
            if (auto * v = std::get_if<Value>(&source))
                co_return std::move(*v);
            if (auto * sync = std::get_if<QSnmpMibRegistry::SyncReader>(&source))
                co_return (*sync)();
            auto task = std::get<QSnmpMibRegistry::AsyncReader>(source)();
            if (m_config.readerTimeout > std::chrono::milliseconds::zero())
                co_return co_await QtCoroutine::withTimeout(task, m_config.readerTimeout);
            co_return co_await task;
        } catch (...) {
            co_return std::nullopt;
        }
    }

    // --- SetRequest (RFC 3416 §4.2.5) -------------------------------------- //

    // The §4.2.5 entry check: would even the echo response (with the largest
    // possible error fields) exceed the local constraint?
    [[nodiscard]] bool setWouldExceedLimit(const Pdu & req, Version version, const QByteArray & community) const {
        Pdu probe = responseSkeleton(req);
        probe.varbinds = req.varbinds;
        probe.errorStatus = version == Version::V1 ? ErrorStatus::GenErr : ErrorStatus::InconsistentName;
        probe.errorIndex = static_cast<qint32>(req.varbinds.size());
        const Message msg{version, community, std::move(probe)};
        const auto encoded = msg.encode();
        return encoded && encoded->size() > m_config.maxMessageSize;
    }

    Pdu processSet(const Pdu & req, bool canWrite) {
        // ---- phase 1: validate every binding (rules 1-13) ----
        if (!canWrite && !req.varbinds.isEmpty()) // rule 1: nothing is in this community's write view
            return errorEcho(req, ErrorStatus::NoAccess, 1);

        struct Action {
            Oid name;
            Value newValue;
            std::optional<QSnmpMibRegistry::WriteHandler> handler; // else: static assignment
            Value previous;                                        // static rollback value
        };
        std::vector<Action> actions;
        actions.reserve(static_cast<std::size_t>(req.varbinds.size()));

        for (qsizetype i = 0; i < req.varbinds.size(); ++i) {
            const VarBind & vb = req.varbinds[i];
            const auto entry = m_mib.find(vb.oid);
            if (!entry) // rules 2/7: nothing here exists or could be created
                return errorEcho(req, ErrorStatus::NotWritable, i + 1);
            if (!entry->write && !entry->writableStatic) // rule 9
                return errorEcho(req, ErrorStatus::NotWritable, i + 1);
            if (vb.value.isException()) // exception markers are never assignable
                return errorEcho(req, ErrorStatus::WrongType, i + 1);

            if (entry->write) {
                const QSnmpMibRegistry::WriteHandler & w = *entry->write;
                if (w.expectedType && vb.value.type() != *w.expectedType) // rule 3
                    return errorEcho(req, ErrorStatus::WrongType, i + 1);
                if (w.test) {
                    std::expected<void, ErrorStatus> ok;
                    try {
                        ok = w.test(vb.value);
                    } catch (...) {
                        return errorEcho(req, ErrorStatus::GenErr, i + 1); // rule 12
                    }
                    if (!ok) {
                        const ErrorStatus status =
                            ok.error() == ErrorStatus::NoError ? ErrorStatus::GenErr : ok.error();
                        return errorEcho(req, status, i + 1); // rules 4/5/6/8/10/11
                    }
                }
                actions.push_back(Action{vb.oid, vb.value, w, Value()});
            } else { // writable static: replacement must keep the stored type
                const Value * current = std::get_if<Value>(&entry->source);
                if (current == nullptr)
                    return errorEcho(req, ErrorStatus::GenErr, i + 1);
                if (!current->isNull() && current->type() != vb.value.type()) // rule 3
                    return errorEcho(req, ErrorStatus::WrongType, i + 1);
                actions.push_back(Action{vb.oid, vb.value, std::nullopt, *current});
            }
        }

        // ---- phase 2: commit all; undo on failure ----
        qsizetype committed = 0;
        qsizetype failed = -1;
        for (qsizetype i = 0; i < static_cast<qsizetype>(actions.size()); ++i) {
            Action & a = actions[static_cast<std::size_t>(i)];
            bool ok = false;
            if (a.handler) {
                try {
                    ok = a.handler->commit(a.newValue);
                } catch (...) {
                    ok = false;
                }
            } else {
                ok = m_mib.setStaticValue(a.name, a.newValue);
            }
            if (!ok) {
                failed = i;
                break;
            }
            ++committed;
        }

        if (failed < 0) {
            Pdu resp = responseSkeleton(req);
            resp.varbinds = req.varbinds; // §4.2: response mirrors the request
            return resp;
        }

        bool undone = true; // roll back in reverse commit order
        for (qsizetype i = committed; i-- > 0;) {
            Action & a = actions[static_cast<std::size_t>(i)];
            if (a.handler) {
                if (!a.handler->undo) {
                    undone = false;
                    continue;
                }
                try {
                    if (!a.handler->undo())
                        undone = false;
                } catch (...) {
                    undone = false;
                }
            } else if (!m_mib.setStaticValue(a.name, a.previous)) {
                undone = false;
            }
        }
        if (!undone) // §4.2.5: undoFailed carries error-index ZERO
            return errorEcho(req, ErrorStatus::UndoFailed, 0);
        return errorEcho(req, ErrorStatus::CommitFailed, failed + 1);
    }

    // --- v1 coexistence (RFC 3584 §4.2.2, §4.4; RAT-3) ----------------------- //

    static ErrorStatus v1Status(ErrorStatus status) {
        switch (status) {
        case ErrorStatus::NoError:
        case ErrorStatus::TooBig:
        case ErrorStatus::NoSuchName:
        case ErrorStatus::BadValue:
        case ErrorStatus::ReadOnly: // never generated (RAT-3); identity for safety
        case ErrorStatus::GenErr:
            return status;
        case ErrorStatus::WrongType:
        case ErrorStatus::WrongLength:
        case ErrorStatus::WrongEncoding:
        case ErrorStatus::WrongValue:
        case ErrorStatus::InconsistentValue:
            return ErrorStatus::BadValue;
        case ErrorStatus::NoAccess:
        case ErrorStatus::NoCreation:
        case ErrorStatus::InconsistentName:
        case ErrorStatus::AuthorizationError:
        case ErrorStatus::NotWritable:
            return ErrorStatus::NoSuchName;
        case ErrorStatus::ResourceUnavailable:
        case ErrorStatus::CommitFailed:
        case ErrorStatus::UndoFailed:
            return ErrorStatus::GenErr;
        }
        return ErrorStatus::GenErr;
    }

    // Rewrites a v2c-semantics response for an SNMPv1 requester: exception
    // values and Counter64 become noSuchName at the first such binding with
    // the request list echoed (RFC 3584 §4.2.2.2/§4.2.2.3), and v2c-only
    // error-status values are mapped per §4.4.
    static void translateToV1(Pdu & resp, const Pdu & req) {
        if (resp.errorStatus == ErrorStatus::NoError) {
            for (qsizetype i = 0; i < resp.varbinds.size(); ++i) {
                const Value & v = resp.varbinds[i].value;
                if (v.isException() || v.type() == Value::Type::Counter64) {
                    resp.errorStatus = ErrorStatus::NoSuchName;
                    resp.errorIndex = static_cast<qint32>(i) + 1;
                    resp.varbinds = req.varbinds;
                    return;
                }
            }
            return;
        }
        resp.errorStatus = v1Status(resp.errorStatus);
        resp.varbinds = req.varbinds; // RFC 1157: error responses are "of identical form"
    }

    // --- response transmission ----------------------------------------------- //

    void transmit(const QByteArray & payload, const Endpoint & peer, ErrorStatus status) {
        if (m_listener.send(payload, peer) < 0) {
            ++m_stats.silentDrops;
            return;
        }
        ++m_stats.responded;
        if (status == ErrorStatus::TooBig)
            ++m_stats.tooBigResponses;
    }

    // Get/GetNext/Set path: an oversized response degrades to the alternate
    // tooBig response (empty bindings, RFC 3416 §4.2.1/§4.2.2/§4.2.5; DEV-1).
    void sendResponse(Pdu resp, Version version, const QByteArray & community, const Endpoint & peer) {
        const qint32 requestId = resp.requestId;
        const ErrorStatus status = resp.errorStatus;
        const Message msg{version, community, std::move(resp)};
        if (const auto encoded = msg.encode(); encoded && encoded->size() <= m_config.maxMessageSize) {
            transmit(*encoded, peer, status);
            return;
        } else if (!encoded || status == ErrorStatus::TooBig) {
            ++m_stats.silentDrops; // unencodable, or the alternate itself failed
            return;
        }
        const Message alternate{version, community, tooBigPdu(requestId)};
        const auto encoded = alternate.encode();
        if (!encoded || encoded->size() > m_config.maxMessageSize) {
            ++m_stats.silentDrops; // the snmpSilentDrops case
            return;
        }
        transmit(*encoded, peer, ErrorStatus::TooBig);
    }

    // GetBulk path (RAT-2): never tooBig — binary-search the largest leading
    // run of bindings whose response fits (RFC 3416 §4.2.3 reason 1), possibly
    // zero of them, and answer noError.
    void sendBulkResponse(Pdu resp, const QByteArray & community, const Endpoint & peer) {
        Message msg{Version::V2c, community, std::move(resp)};
        Pdu & pdu = std::get<Pdu>(msg.pdu);
        if (const auto encoded = msg.encode(); !encoded) {
            ++m_stats.silentDrops;
            return;
        } else if (encoded->size() <= m_config.maxMessageSize) {
            transmit(*encoded, peer, pdu.errorStatus);
            return;
        }
        if (pdu.errorStatus != ErrorStatus::NoError) {
            ++m_stats.silentDrops; // oversized genErr echo: discard (§4.2.3 last ¶)
            return;
        }
        const QList<VarBind> all = std::move(pdu.varbinds);
        qsizetype lo = 0;
        qsizetype hi = all.size() - 1; // full list already failed
        while (lo < hi) {
            const qsizetype mid = lo + (hi - lo + 1) / 2;
            pdu.varbinds = all.first(mid);
            const auto encoded = msg.encode();
            if (encoded && encoded->size() <= m_config.maxMessageSize)
                lo = mid;
            else
                hi = mid - 1;
        }
        pdu.varbinds = all.first(lo);
        const auto encoded = msg.encode();
        if (!encoded || encoded->size() > m_config.maxMessageSize) {
            ++m_stats.silentDrops;
            return;
        }
        transmit(*encoded, peer, ErrorStatus::NoError);
    }

    // Generous BER size overestimate, only used to bound GetBulk generation.
    static qsizetype approxVarBindSize(const VarBind & vb) {
        qsizetype valueSize = 0;
        switch (vb.value.type()) {
        case Value::Type::Null:
        case Value::Type::NoSuchObject:
        case Value::Type::NoSuchInstance:
        case Value::Type::EndOfMibView:
            valueSize = 2;
            break;
        case Value::Type::Integer:
        case Value::Type::Counter32:
        case Value::Type::Gauge32:
        case Value::Type::TimeTicks:
            valueSize = 6;
            break;
        case Value::Type::Counter64:
            valueSize = 11;
            break;
        case Value::Type::IpAddress:
            valueSize = 6;
            break;
        case Value::Type::OctetString:
            valueSize = 4 + vb.value.octetString()->size();
            break;
        case Value::Type::Opaque:
            valueSize = 4 + vb.value.opaque()->size();
            break;
        case Value::Type::Oid:
            valueSize = 4 + vb.value.oid()->size() * 5;
            break;
        }
        return 8 + vb.oid.size() * 5 + valueSize;
    }

    // --- notification internals ---------------------------------------------- //

    // RFC 3416 §4.2.6/§4.2.7: sysUpTime.0 then snmpTrapOID.0 lead the list.
    QList<VarBind> notificationBindings(const Oid & trapOid, const QList<VarBind> & objects) const {
        QList<VarBind> bindings;
        bindings.reserve(objects.size() + 2);
        bindings.append(VarBind{Oid{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value::timeTicks(upTimeTicks())});
        bindings.append(VarBind{Oid{1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0}, Value::oid(trapOid)});
        bindings += objects;
        return bindings;
    }

    // RFC 3584 §3.2: derive v1 trap parameters from a v2 trap OID.
    std::expected<void, QSnmpNotifyError> sendTrapV1Translated(const QSnmpTrapTarget & target, const Oid & trapOid,
                                                               const QList<VarBind> & objects) {
        using Err = QSnmpNotifyError;
        for (const VarBind & vb : objects) {
            if (vb.value.type() == Value::Type::Counter64)
                return std::unexpected(
                    Err{Err::Kind::InvalidArgument,
                        QStringLiteral("Counter64 cannot be represented in an SNMPv1 trap (RFC 3584 §3.2)"),
                        {},
                        {}});
        }
        static const Oid snmpTraps{1, 3, 6, 1, 6, 3, 1, 1, 5};
        static const Oid snmpTrapEnterprise0{1, 3, 6, 1, 6, 3, 1, 1, 4, 3, 0};

        Oid enterprise;
        auto generic = GenericTrap::EnterpriseSpecific;
        qint32 specific = 0;
        const bool standard = trapOid.size() == snmpTraps.size() + 1 && trapOid.startsWith(snmpTraps) &&
                              trapOid[trapOid.size() - 1] >= 1 && trapOid[trapOid.size() - 1] <= 6;
        if (standard) { // §3.2 rules 1/3/4 for the six RFC 3418 traps
            generic = static_cast<GenericTrap>(trapOid[trapOid.size() - 1] - 1);
            enterprise = snmpTraps;
            for (const VarBind & vb : objects) {
                if (vb.oid == snmpTrapEnterprise0) {
                    if (const auto o = vb.value.oid())
                        enterprise = *o;
                }
            }
        } else {
            if (trapOid.size() < 3)
                return std::unexpected(
                    Err{Err::Kind::InvalidArgument,
                        QStringLiteral("trap OID %1 is too short to derive a v1 enterprise (RFC 3584 §3.2)")
                            .arg(trapOid.toString()),
                        {},
                        {}});
            // next-to-last arc zero: strip two arcs, else strip one
            enterprise = trapOid[trapOid.size() - 2] == 0 ? trapOid.parent().parent() : trapOid.parent();
            specific = static_cast<qint32>(trapOid[trapOid.size() - 1]);
        }
        return sendTrapV1(target, enterprise, generic, specific, objects);
    }

    // RFC 3584 §3.2 rule 2: this entity's IPv4 address, else 0.0.0.0.
    [[nodiscard]] QHostAddress v1AgentAddress() const {
        if (!m_config.agentAddress.isNull())
            return m_config.agentAddress;
        const QHostAddress bound = m_listener.localAddress();
        bool isV4 = false;
        const quint32 v4 = bound.toIPv4Address(&isV4);
        if (isV4 && v4 != 0)
            return QHostAddress(v4);
        return QHostAddress(QHostAddress::AnyIPv4); // 0.0.0.0
    }

    std::expected<void, QSnmpNotifyError> transmitNotification(const Message & msg, const Endpoint & to) {
        using Err = QSnmpNotifyError;
        auto transport = notifyTransport();
        if (!transport)
            return std::unexpected(Err{Err::Kind::SendFailed, transport.error(), {}, {}});
        const auto encoded = msg.encode();
        if (!encoded)
            return std::unexpected(Err{Err::Kind::EncodeFailed, encoded.error().text(), {}, {}});
        if ((*transport)->listener().send(*encoded, to) < 0)
            return std::unexpected(
                Err{Err::Kind::SendFailed,
                    QStringLiteral("send to %1 failed: %2").arg(to.toString(), (*transport)->listener().errorString()),
                    {},
                    {}});
        ++m_stats.trapsSent;
        return {};
    }

    std::expected<QSnmpTransport *, QString> notifyTransport() {
        if (!m_notify) {
            m_notify.emplace(QSnmpTransport::CorrelationIdPeek(peekRequestId));
            if (auto opened = m_notify->open(m_config.notifyBindAddress); !opened) {
                const QString why = opened.error();
                m_notify.reset();
                return std::unexpected(why);
            }
        }
        return &*m_notify;
    }

    // --- SNMPv3 serving (task #18): the agent as the RFC 3414 authoritative
    //     engine. Pure-codec primitives (qsnmp/usm.hpp) + QSnmpEngineIdentity
    //     compose into the §3.2 receive ladder; PDU semantics reuse the same
    //     processors as v2c (RFC 3416 over v3, no v1 translation). ----------- //

    struct V3User {
        QSnmpV3AgentUser config;
        QByteArray authKey; // localized against our engine ID
        QByteArray privKey;
    };

    std::expected<void, QString> initializeV3() {
        // Engine identity: persistent when both callbacks are set (start()
        // fails if boots cannot be saved), ephemeral otherwise.
        if (m_config.loadEngineState || m_config.saveEngineState) {
            if (!m_config.loadEngineState || !m_config.saveEngineState)
                return std::unexpected(QStringLiteral("engine persistence needs BOTH loadEngineState and "
                                                      "saveEngineState (they persist together or not at all)"));
            auto engine = QSnmpEngineIdentity::start(m_config.loadEngineState, m_config.saveEngineState,
                                                     m_config.enterpriseNumber);
            if (!engine)
                return std::unexpected(engine.error());
            m_engine.emplace(std::move(*engine));
        } else {
            m_engine.emplace(QSnmpEngineIdentity::ephemeral(m_config.enterpriseNumber));
        }

        m_v3Users.clear();
        for (const QSnmpV3AgentUser & user : m_config.v3Users) {
            if (user.userName.isEmpty() || user.userName.size() > 32)
                return std::unexpected(QStringLiteral("v3 user name must be 1..32 octets (RFC 3414 §2.4)"));
            if (user.privProtocol != usm::PrivProtocol::None) {
                if (user.authProtocol == usm::AuthProtocol::None)
                    return std::unexpected(QStringLiteral("v3 user '%1': privacy requires authentication")
                                               .arg(QString::fromUtf8(user.userName)));
                if (!crypto::privacyCompiled)
                    return std::unexpected(QStringLiteral("v3 user '%1' wants privacy but qsnmp was built "
                                                          "without QSNMP_WITH_PRIVACY")
                                               .arg(QString::fromUtf8(user.userName)));
            }
            V3User localized{user, {}, {}};
            if (user.authProtocol != usm::AuthProtocol::None) {
                localized.authKey =
                    !user.authKeyLocalized.isEmpty()
                        ? user.authKeyLocalized
                        : usm::localizedKeyFromPassword(user.authPassword, m_engine->engineId(), user.authProtocol);
                if (localized.authKey.size() != usm::keyLength(user.authProtocol))
                    return std::unexpected(QStringLiteral("v3 user '%1': no usable authentication key")
                                               .arg(QString::fromUtf8(user.userName)));
            }
            if (user.privProtocol != usm::PrivProtocol::None) {
                localized.privKey =
                    !user.privKeyLocalized.isEmpty()
                        ? user.privKeyLocalized
                        : usm::localizedKeyFromPassword(user.privPassword, m_engine->engineId(), user.authProtocol);
                if (localized.privKey.size() < 16)
                    return std::unexpected(
                        QStringLiteral("v3 user '%1': no usable privacy key").arg(QString::fromUtf8(user.userName)));
            }
            m_v3Users.insert_or_assign(user.userName, std::move(localized));
        }
        if (m_v3Salt == 0)
            m_v3Salt = QRandomGenerator::system()->generate64() | 1;
        return {};
    }

    quint32 bumpUsmStat(usm::UsmStat stat) {
        return ++m_stats.usmStats[static_cast<std::size_t>(stat)];
    }

    // The RFC 3414 §3.2 receive ladder. Every Report decision mirrors the
    // ratified rules: unauthenticated Reports carry the engine ID but ZERO
    // boots/time (never seed timeliness outward unauthenticated); the
    // notInTimeWindows and decryptionErrors Reports are SIGNED — the only
    // way the non-authoritative side may adopt our clock.
    QtCoroutine::QTask<void> handleV3Datagram(QNetworkDatagram datagram, Endpoint peer) {
        auto decoded = V3Message::decode(datagram.data());
        if (!decoded) {
            ++m_stats.silentDrops;
            co_return;
        }
        V3Message & msg = *decoded;
        if (msg.securityModel != 3) { // only USM is implemented
            ++m_stats.silentDrops;
            co_return;
        }

        // §3.2(3)/(4) + RFC 3414 §4 discovery: unknown or empty engine ID.
        if (msg.usm.engineId != m_engine->engineId()) {
            const quint32 count = bumpUsmStat(usm::UsmStat::UnknownEngineIds);
            sendV3Report(msg, usm::UsmStat::UnknownEngineIds, count, nullptr, peer);
            co_return;
        }

        // §3.2(4): user lookup.
        const auto userIt = m_v3Users.find(msg.usm.userName);
        if (userIt == m_v3Users.end()) {
            const quint32 count = bumpUsmStat(usm::UsmStat::UnknownUserNames);
            if (msg.reportable)
                sendV3Report(msg, usm::UsmStat::UnknownUserNames, count, nullptr, peer);
            co_return;
        }
        const V3User & user = userIt->second;

        // §3.2(5): the message's securityLevel must not exceed what the user
        // supports — nor undercut the configured minimum (the VACM-less
        // anti-downgrade rule; see QSnmpV3AgentUser::minimumSecurityLevel).
        if (msg.securityLevel > user.config.capability() || msg.securityLevel < user.config.requiredLevel()) {
            const quint32 count = bumpUsmStat(usm::UsmStat::UnsupportedSecLevels);
            if (msg.reportable)
                sendV3Report(msg, usm::UsmStat::UnsupportedSecLevels, count, nullptr, peer);
            co_return;
        }

        if (msg.securityLevel != SecurityLevel::NoAuthNoPriv) {
            // §3.2(6): authentication, before anything is believed.
            if (!usm::verify(datagram.data(), user.authKey, user.config.authProtocol)) {
                const quint32 count = bumpUsmStat(usm::UsmStat::WrongDigests);
                if (msg.reportable)
                    sendV3Report(msg, usm::UsmStat::WrongDigests, count, nullptr, peer);
                co_return;
            }
            // §3.2(7): timeliness; the resync Report MUST be authenticated.
            if (!m_engine->inTimeWindow(msg.usm.engineBoots, msg.usm.engineTime)) {
                const quint32 count = bumpUsmStat(usm::UsmStat::NotInTimeWindows);
                sendV3Report(msg, usm::UsmStat::NotInTimeWindows, count, &user, peer);
                co_return;
            }
        }

        // §3.2(8): privacy.
        if (msg.isEncrypted()) {
            if (!usm::decryptInMessage(msg, user.privKey, user.config.privProtocol)) {
                const quint32 count = bumpUsmStat(usm::UsmStat::DecryptionErrors);
                if (msg.reportable)
                    sendV3Report(msg, usm::UsmStat::DecryptionErrors, count, &user, peer);
                co_return;
            }
        }

        const ScopedPdu * scoped = msg.scopedPdu();
        if (scoped == nullptr) {
            ++m_stats.silentDrops;
            co_return;
        }
        // Context: we serve the default context of this engine only.
        if ((!scoped->contextEngineId.isEmpty() && scoped->contextEngineId != m_engine->engineId()) ||
            !scoped->contextName.isEmpty()) {
            ++m_stats.silentDrops;
            co_return;
        }

        const Pdu & req = scoped->pdu;
        Pdu resp;
        switch (req.type) {
        case PduType::GetRequest:
            resp = co_await processGet(req);
            break;
        case PduType::GetNextRequest:
            resp = co_await processGetNext(req, /*skipCounter64=*/false);
            break;
        case PduType::GetBulkRequest:
            resp = co_await processGetBulk(req);
            break;
        case PduType::SetRequest:
            if (v3SetWouldExceedLimit(msg, *scoped, user)) { // §4.2.5 pre-check
                sendV3Response(msg, *scoped, tooBigPdu(req.requestId), user, peer, false);
                co_return;
            }
            resp = processSet(req, user.config.allowWrite);
            break;
        default: // Response/Report/Trap/Inform are not requests
            ++m_stats.silentDrops;
            co_return;
        }
        sendV3Response(msg, *scoped, std::move(resp), user, peer, req.type == PduType::GetBulkRequest);
    }

    // Report-PDU per RFC 3412 §7: msgID echoed for correlation, request-id
    // echoed when readable. signer == nullptr -> unauthenticated identity
    // Report (engine ID only, boots/time ZERO); signer set -> authNoPriv,
    // signed, carrying our real clock (the §2.2-safe resync path).
    void sendV3Report(const V3Message & request, usm::UsmStat stat, quint32 count, const V3User * signer,
                      const Endpoint & peer) {
        Pdu report;
        report.type = PduType::Report;
        report.requestId = request.requestId().value_or(0);
        report.varbinds.append(VarBind{usm::usmStatsOid(stat), Value::counter32(count)});

        V3Message reply;
        reply.msgId = request.msgId;
        reply.msgMaxSize = static_cast<qint32>(m_config.maxMessageSize);
        reply.reportable = false;
        reply.securityModel = 3;
        reply.usm.engineId = m_engine->engineId();
        if (signer != nullptr) {
            reply.securityLevel = SecurityLevel::AuthNoPriv;
            reply.usm.engineBoots = static_cast<qint32>(m_engine->boots());
            reply.usm.engineTime = m_engine->engineTime();
            reply.usm.userName = request.usm.userName;
        } else {
            reply.securityLevel = SecurityLevel::NoAuthNoPriv;
            reply.usm.engineBoots = 0; // never seed timeliness unauthenticated
            reply.usm.engineTime = 0;
        }
        reply.scopedPduData = ScopedPdu{m_engine->engineId(), QByteArray(), std::move(report)};

        const auto encoded = signer != nullptr
                                 ? usm::encodeSigned(std::move(reply), signer->authKey, signer->config.authProtocol)
                                 : reply.encode();
        if (!encoded) {
            ++m_stats.silentDrops;
            return;
        }
        transmit(*encoded, peer, ErrorStatus::NoError);
    }

    // The response size limit for one exchange: the requester's msgMaxSize
    // (floored at the RFC 3412 §6.3 minimum) capped by our local constraint.
    [[nodiscard]] qsizetype v3ResponseLimit(const V3Message & request) const {
        const qsizetype theirs = std::max<qsizetype>(request.msgMaxSize, minimumMessageSize);
        return std::min(theirs, m_config.maxMessageSize);
    }

    // Size probe: the encoded size of the reply BEFORE sealing, with the MAC
    // placeholder in place. Encryption changes the size by at most the
    // cipher pad (<= 8) plus small framing deltas; `sealMargin` covers it.
    static constexpr qsizetype sealMargin = 24;

    [[nodiscard]] qsizetype v3ProbeSize(V3Message & reply, const V3User & user) const {
        if (reply.securityLevel != SecurityLevel::NoAuthNoPriv)
            reply.usm.authParams = QByteArray(usm::macLength(user.config.authProtocol), '\0');
        const auto probe = reply.encode();
        return probe ? probe->size() : -1;
    }

    // §4.2.5 first step under v3: would even the echo response (maximal
    // error fields) exceed the exchange limit?
    [[nodiscard]] bool v3SetWouldExceedLimit(const V3Message & request, const ScopedPdu & scoped, const V3User & user) {
        Pdu probe = responseSkeleton(scoped.pdu);
        probe.varbinds = scoped.pdu.varbinds;
        probe.errorStatus = ErrorStatus::InconsistentName;
        probe.errorIndex = static_cast<qint32>(scoped.pdu.varbinds.size());
        V3Message reply = v3ResponseSkeleton(request, user);
        reply.scopedPduData = ScopedPdu{m_engine->engineId(), QByteArray(), std::move(probe)};
        const qsizetype size = v3ProbeSize(reply, user);
        return size >= 0 && size + sealMargin > v3ResponseLimit(request);
    }

    [[nodiscard]] V3Message v3ResponseSkeleton(const V3Message & request, const V3User & user) {
        V3Message reply;
        reply.msgId = request.msgId;
        reply.msgMaxSize = static_cast<qint32>(m_config.maxMessageSize);
        reply.reportable = false;
        reply.securityLevel = request.securityLevel;
        reply.securityModel = 3;
        reply.usm.engineId = m_engine->engineId();
        reply.usm.userName = user.config.userName;
        if (request.securityLevel != SecurityLevel::NoAuthNoPriv) {
            reply.usm.engineBoots = static_cast<qint32>(m_engine->boots());
            reply.usm.engineTime = m_engine->engineTime();
        }
        return reply;
    }

    // Build, size-control, seal (encrypt + sign as the request demands) and
    // transmit one v3 response. GetBulk responses are trimmed to fit (RAT-2:
    // never tooBig); everything else degrades to the tooBig alternate.
    void sendV3Response(const V3Message & request, const ScopedPdu & requestScoped, Pdu resp, const V3User & user,
                        const Endpoint & peer, bool isBulk) {
        const qsizetype limit = v3ResponseLimit(request);
        const qint32 requestId = resp.requestId;

        V3Message reply = v3ResponseSkeleton(request, user);
        reply.scopedPduData = ScopedPdu{m_engine->engineId(), requestScoped.contextName, std::move(resp)};

        qsizetype size = v3ProbeSize(reply, user);
        if (size < 0) {
            ++m_stats.silentDrops; // response not encodable
            return;
        }
        if (size + sealMargin > limit) {
            ScopedPdu & scoped = *reply.scopedPdu();
            if (isBulk && scoped.pdu.errorStatus == ErrorStatus::NoError) {
                // binary-search the largest leading binding run that fits
                const QList<VarBind> all = std::move(scoped.pdu.varbinds);
                qsizetype lo = 0;
                qsizetype hi = all.size() - 1;
                while (lo < hi) {
                    const qsizetype mid = lo + (hi - lo + 1) / 2;
                    scoped.pdu.varbinds = all.first(mid);
                    size = v3ProbeSize(reply, user);
                    if (size >= 0 && size + sealMargin <= limit)
                        lo = mid;
                    else
                        hi = mid - 1;
                }
                scoped.pdu.varbinds = all.first(lo);
            } else {
                scoped.pdu = tooBigPdu(requestId); // empty bindings, index 0
            }
        }

        const ErrorStatus finalStatus = reply.scopedPdu()->pdu.errorStatus; // before sealing

        std::expected<QByteArray, Error> sealed;
        if (request.securityLevel == SecurityLevel::AuthPriv) {
            if (auto enc = usm::encryptInMessage(reply, user.privKey, user.config.privProtocol, m_v3Salt); !enc) {
                ++m_stats.silentDrops;
                return;
            }
            sealed = usm::encodeSigned(std::move(reply), user.authKey, user.config.authProtocol);
        } else if (request.securityLevel == SecurityLevel::AuthNoPriv) {
            sealed = usm::encodeSigned(std::move(reply), user.authKey, user.config.authProtocol);
        } else {
            reply.usm.authParams.clear();
            sealed = reply.encode();
        }
        if (!sealed || sealed->size() > limit) {
            ++m_stats.silentDrops; // the snmpSilentDrops case
            return;
        }
        transmit(*sealed, peer, finalStatus);
    }

    // --- members (m_serveTask LAST: destroyed first, while everything its
    //     suspended frames reference is still alive) -------------------------- //

    QSnmpAgentConfig m_config;
    QSnmpMibRegistry m_mib;
    QSnmpAgentStats m_stats;
    QElapsedTimer m_upTime;
    std::function<void(const Endpoint &, const QByteArray &)> m_authFailureHandler;
    QSnmpDatagramListener m_listener;
    std::optional<QSnmpTransport> m_notify;
    std::optional<QSnmpEngineIdentity> m_engine; // set by start() when v3 users exist
    std::map<QByteArray, V3User> m_v3Users;      // localized at start()
    quint64 m_v3Salt = 0;                        // randomized in initializeV3()
    std::stop_source m_stop;
    bool m_running = false;
    std::optional<QtCoroutine::QTask<void>> m_serveTask;
};

} // namespace qsnmp
