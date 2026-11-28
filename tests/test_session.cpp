// Manager session tests against a scripted loopback fake agent:
// verbs (get/getNext/getBulk/set), getAll chunking and tooBig recovery,
// typed error mapping, per-varbind v2c exceptions, walk (v1 + v2c,
// termination and loop guard), walkTable row/column grouping, inform
// sender, trap listener (v1 trap, v2c trap, inform acknowledgment), the
// shallow peekRequestId used for transport correlation, and the v3 engine
// ID accessor and check against the library's own QSnmpAgent.
#include <QtTest/QtTest>

#include <algorithm>
#include <array>
#include <thread>

#include <QNetworkDatagram>
#include <QUdpSocket>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/agent.hpp>
#include <qsnmp/session.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;
using QtCoroutine::waitFor;

namespace {

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

// A scripted fake agent: decodes every incoming message, passes it to the
// script, and sends back whatever message the script returns.
class FakeAgent {
public:
    using Script = std::function<std::optional<Message>(const Message &)>;

    explicit FakeAgent(Script script)
        : m_script(std::move(script)) {
        const auto bound = m_listener.bind(QHostAddress::LocalHost);
        Q_ASSERT(bound.has_value());
        m_listener.setDatagramHandler([this](const QNetworkDatagram & d) {
            ++m_received;
            auto decoded = Message::decode(d.data());
            if (!decoded) {
                ++m_undecodable;
                return;
            }
            if (auto reply = m_script(*decoded)) {
                const auto encoded = reply->encode();
                Q_ASSERT(encoded.has_value());
                m_listener.send(*encoded, {d.senderAddress(), static_cast<quint16>(d.senderPort())});
            }
        });
    }

    Endpoint endpoint() const {
        return {QHostAddress(QHostAddress::LocalHost), m_listener.localPort()};
    }

    int received() const {
        return m_received;
    }

    int undecodable() const {
        return m_undecodable;
    }

private:
    QSnmpDatagramListener m_listener;
    Script m_script;
    int m_received = 0;
    int m_undecodable = 0;
};

// Response echoing the request envelope, with the given varbinds.
Message respond(const Message & request, QList<VarBind> varbinds, ErrorStatus status = ErrorStatus::NoError,
                qint32 errorIndex = 0) {
    const Pdu & req = std::get<Pdu>(request.pdu);
    Pdu pdu;
    pdu.type = PduType::Response;
    pdu.requestId = req.requestId;
    pdu.errorStatus = status;
    pdu.errorIndex = errorIndex;
    pdu.varbinds = std::move(varbinds);
    return Message{request.version, request.community, std::move(pdu)};
}

QSnmpSessionConfig configFor(const FakeAgent & agent, Version version = Version::V2c) {
    QSnmpSessionConfig cfg;
    cfg.target = agent.endpoint();
    cfg.version = version;
    cfg.bindAddress = QHostAddress::LocalHost;
    cfg.retry = {100ms, 1};
    return cfg;
}

const Oid sysDescr0 = oid("1.3.6.1.2.1.1.1.0");
const Oid sysUpTime0 = oid("1.3.6.1.2.1.1.3.0");

// A scripted MIB for walk-shaped tests: `leaves` in lexicographic order;
// answers GetNext/GetBulk with successors, and past the end with
// endOfMibView (v2c) or noSuchName (v1, which has neither exception).
FakeAgent::Script mibScript(QList<VarBind> leaves) {
    return [leaves = std::move(leaves)](const Message & m) -> std::optional<Message> {
        const Pdu & req = std::get<Pdu>(m.pdu);
        if (req.type != PduType::GetNextRequest && req.type != PduType::GetBulkRequest)
            return std::nullopt;
        const qint32 count = req.type == PduType::GetBulkRequest ? req.maxRepetitions : 1;
        qsizetype i = 0;
        while (i < leaves.size() && !(req.varbinds[0].oid < leaves[i].oid))
            ++i;
        QList<VarBind> out;
        for (qsizetype k = 0; k < count && i + k < leaves.size(); ++k)
            out.append(leaves[i + k]);
        if (out.isEmpty()) {
            if (m.version == Version::V1)
                return respond(m, req.varbinds, ErrorStatus::NoSuchName, 1);
            out.append(VarBind{req.varbinds[0].oid, Value::endOfMibView()});
        }
        return respond(m, std::move(out));
    };
}

// ---- SNMPv3 against the library's own agent ---------------------------

const QByteArray v3UserName = QByteArrayLiteral("pin-user");
const QByteArray v3AuthPassword = QByteArrayLiteral("pin-authpass");
const QByteArray v3PrivUserName = QByteArrayLiteral("pin-priv-user");
const QByteArray v3PrivPassword = QByteArrayLiteral("pin-privpass");

// A QSnmpAgent on an ephemeral loopback port serving sysDescr.0 to the
// "public" community and to one SHA-1 authNoPriv v3 user (plus an AES-128
// authPriv user when privacy is compiled in). Without
// persistence callbacks every start() creates a fresh engine identity;
// `persistIdentity` keeps it (and bumps boots) across restarts instead.
class LocalAgent {
public:
    explicit LocalAgent(bool persistIdentity = false)
        : m_agent(makeConfig(persistIdentity ? &m_store : nullptr)) {
        m_agent.mib().insert(sysDescr0, Value::octetString(u"qsnmp agent"));
        const auto started = m_agent.start();
        Q_ASSERT(started.has_value());
    }

    Endpoint endpoint() const {
        return {QHostAddress(QHostAddress::LocalHost), m_agent.localPort()};
    }

    QByteArray engineId() {
        return m_agent.engineIdentity()->engineId();
    }

    quint32 boots() {
        return m_agent.engineIdentity()->boots();
    }

    const QSnmpAgentStats & stats() const {
        return m_agent.stats();
    }

    QSnmpAgent & agent() {
        return m_agent;
    }

    // stop() + start() on the same socket: a device restart. The engine ID
    // changes unless the identity is persisted.
    bool restart() {
        m_agent.stop();
        if (!QTest::qWaitFor([this] { return !m_agent.isRunning(); }))
            return false;
        return m_agent.start().has_value();
    }

private:
    static QSnmpAgentConfig makeConfig(std::optional<QSnmpEngineIdentity::State> * store) {
        QSnmpAgentConfig cfg;
        cfg.address = QHostAddress::LocalHost;
        cfg.port = 0;
        QSnmpV3AgentUser user;
        user.userName = v3UserName;
        user.authProtocol = usm::AuthProtocol::Sha1;
        user.authPassword = v3AuthPassword;
        cfg.v3Users = {user};
        if (crypto::privacyCompiled) {
            QSnmpV3AgentUser privUser = user;
            privUser.userName = v3PrivUserName;
            privUser.privProtocol = usm::PrivProtocol::Aes128;
            privUser.privPassword = v3PrivPassword;
            // The session's time-sync message is authNoPriv.
            privUser.minimumSecurityLevel = SecurityLevel::AuthNoPriv;
            cfg.v3Users.append(privUser);
        }
        if (store != nullptr) {
            cfg.loadEngineState = [store] { return *store; };
            cfg.saveEngineState = [store](const QSnmpEngineIdentity::State & s) {
                *store = s;
                return true;
            };
        }
        return cfg;
    }

    std::optional<QSnmpEngineIdentity::State> m_store; // before m_agent: its config refers to it
    QSnmpAgent m_agent;
};

// Forwards datagrams between a session and an upstream agent and keeps a
// copy of everything the session sent: the record of what went on the wire.
// An interceptor can answer a datagram in the agent's place.
class RecordingRelay {
public:
    // Returns the reply for a datagram from the session, or nullopt to
    // forward it to the agent; an empty reply holds the datagram (neither
    // answered nor forwarded). Intercepted datagrams are recorded too.
    using Interceptor = std::function<std::optional<QByteArray>(const QByteArray & datagram)>;

    explicit RecordingRelay(Endpoint upstream)
        : m_upstream(std::move(upstream)) {
        const bool front = m_front.bind(QHostAddress::LocalHost, 0);
        const bool back = m_back.bind(QHostAddress::LocalHost, 0);
        Q_ASSERT(front && back);
        QObject::connect(&m_front, &QUdpSocket::readyRead, &m_front, [this] {
            while (m_front.hasPendingDatagrams()) {
                const QNetworkDatagram d = m_front.receiveDatagram();
                m_client = {d.senderAddress(), static_cast<quint16>(d.senderPort())};
                m_sent.append(d.data());
                if (m_interceptor) {
                    if (const auto reply = m_interceptor(d.data())) {
                        ++m_intercepted;
                        if (!reply->isEmpty())
                            m_front.writeDatagram(*reply, m_client.address, m_client.port);
                        continue;
                    }
                }
                m_back.writeDatagram(d.data(), m_upstream.address, m_upstream.port);
            }
        });
        QObject::connect(&m_back, &QUdpSocket::readyRead, &m_back, [this] {
            while (m_back.hasPendingDatagrams()) {
                const QNetworkDatagram d = m_back.receiveDatagram();
                m_front.writeDatagram(d.data(), m_client.address, m_client.port);
            }
        });
    }

    Endpoint endpoint() const {
        return {QHostAddress(QHostAddress::LocalHost), m_front.localPort()};
    }

    void setInterceptor(Interceptor interceptor) {
        m_interceptor = std::move(interceptor);
    }

    // Datagrams the interceptor answered or held.
    int intercepted() const {
        return m_intercepted;
    }

    // Sends a datagram to the session as if the agent had answered.
    void replyToSession(const QByteArray & datagram) {
        m_front.writeDatagram(datagram, m_client.address, m_client.port);
    }

    // Sends a held datagram on to the agent; its answer reaches the session.
    void forwardToAgent(const QByteArray & datagram) {
        m_back.writeDatagram(datagram, m_upstream.address, m_upstream.port);
    }

    // Every datagram the session sent.
    qsizetype sentCount() const {
        return m_sent.size();
    }

    // v3 messages with the authentication flag set (authNoPriv or authPriv),
    // optionally only those addressed to `engineId`.
    qsizetype authenticatedSent(const std::optional<QByteArray> & engineId = std::nullopt) const {
        return std::ranges::count_if(m_sent, [&engineId](const QByteArray & datagram) {
            const auto msg = V3Message::decode(datagram);
            return msg && msg->securityLevel != SecurityLevel::NoAuthNoPriv &&
                   (!engineId || msg->usm.engineId == *engineId);
        });
    }

    // v3 discovery probes: noAuthNoPriv with an empty engine ID.
    qsizetype probesSent() const {
        return std::ranges::count_if(m_sent, [](const QByteArray & datagram) {
            const auto msg = V3Message::decode(datagram);
            return msg && msg->securityLevel == SecurityLevel::NoAuthNoPriv && msg->usm.engineId.isEmpty();
        });
    }

private:
    QUdpSocket m_front; // the session's target
    QUdpSocket m_back;  // talks to the agent
    Endpoint m_upstream;
    Endpoint m_client;
    QList<QByteArray> m_sent;
    Interceptor m_interceptor;
    int m_intercepted = 0;
};

// An authenticated v3 message from the session, decoded (nullopt for
// anything else). Its ScopedPDU is readable: the tests use authNoPriv.
std::optional<V3Message> authenticatedMessage(const QByteArray & datagram) {
    auto msg = V3Message::decode(datagram);
    if (!msg || msg->securityLevel == SecurityLevel::NoAuthNoPriv || msg->scopedPdu() == nullptr)
        return std::nullopt;
    return std::move(*msg);
}

// The session's time-sync message carries no varbinds; requests do.
bool isTimeSync(const V3Message & msg) {
    return msg.scopedPdu()->pdu.varbinds.isEmpty();
}

// The unauthenticated Report an agent sends back for a message it will not
// process: usmStats counter `stat`, `engineId` as the authoritative engine.
// pysnmp 7.1.30 answers a request addressed to an engine ID it no longer
// has with usmStatsUnknownUserNames and its new engine ID.
QByteArray usmReport(const V3Message & request, usm::UsmStat stat, const QByteArray & engineId, qint32 boots = 0,
                     qint32 time = 0) {
    Pdu pdu;
    pdu.type = PduType::Report;
    pdu.requestId = request.requestId().value_or(0);
    pdu.varbinds = {VarBind{usm::usmStatsOid(stat), Value::counter32(1)}};
    V3Message report;
    report.msgId = request.msgId;
    report.usm.engineId = engineId;
    report.usm.engineBoots = boots;
    report.usm.engineTime = time;
    report.usm.userName = request.usm.userName;
    report.scopedPduData = ScopedPdu{engineId, {}, std::move(pdu)};
    const auto bytes = report.encode();
    Q_ASSERT(bytes.has_value());
    return *bytes;
}

// A reply to `request` signed with the key localized to `engineId`, as that
// engine would send it: a usmStatsNotInTimeWindows Report, or a Response
// carrying sysUpTime.0. Either carries the clock boots/time.
QByteArray signedReply(const V3Message & request, const QByteArray & engineId, bool notInTimeWindows, qint32 boots,
                       qint32 time) {
    Pdu pdu;
    pdu.requestId = request.requestId().value_or(0);
    if (notInTimeWindows) {
        pdu.type = PduType::Report;
        pdu.varbinds = {VarBind{usm::usmStatsOid(usm::UsmStat::NotInTimeWindows), Value::counter32(1)}};
    } else {
        pdu.type = PduType::Response;
        pdu.varbinds = {VarBind{sysUpTime0, Value::timeTicks(5)}};
    }
    V3Message reply;
    reply.msgId = request.msgId;
    reply.securityLevel = SecurityLevel::AuthNoPriv;
    reply.usm.engineId = engineId;
    reply.usm.engineBoots = boots;
    reply.usm.engineTime = time;
    reply.usm.userName = request.usm.userName;
    reply.scopedPduData = ScopedPdu{engineId, {}, std::move(pdu)};
    const QByteArray key = usm::localizedKeyFromPassword(v3AuthPassword, engineId, usm::AuthProtocol::Sha1);
    const auto bytes = usm::encodeSigned(std::move(reply), key, usm::AuthProtocol::Sha1);
    Q_ASSERT(bytes.has_value());
    return *bytes;
}

QSnmpSessionConfig v3ConfigFor(const Endpoint & target) {
    QSnmpSessionConfig cfg;
    cfg.target = target;
    cfg.bindAddress = QHostAddress::LocalHost;
    cfg.retry = {300ms, 1};
    QSnmpV3User user;
    user.userName = v3UserName;
    user.authProtocol = usm::AuthProtocol::Sha1;
    user.authPassword = v3AuthPassword;
    user.securityLevel = SecurityLevel::AuthNoPriv;
    cfg.v3User = user;
    return cfg;
}

// Trust on first use: pins the first engine ID it sees, refuses any other.
struct PinningCheck {
    QByteArray pinned;
    QList<QByteArray> seen;

    QSnmpSession::EngineIdCheck fn() {
        return [this](const QByteArray & engineId) {
            seen.append(engineId);
            if (pinned.isEmpty())
                pinned = engineId;
            return engineId == pinned ? QSnmpSession::EngineIdDecision::Allow : QSnmpSession::EngineIdDecision::Refuse;
        };
    }
};

QSnmpSessionConfig v3PrivConfigFor(const Endpoint & target) {
    QSnmpSessionConfig cfg = v3ConfigFor(target);
    cfg.v3User->userName = v3PrivUserName;
    cfg.v3User->privProtocol = usm::PrivProtocol::Aes128;
    cfg.v3User->privPassword = v3PrivPassword;
    cfg.v3User->securityLevel = SecurityLevel::AuthPriv;
    return cfg;
}

// An engine ID check that records what it was asked and answers `decision`.
struct RecordingCheck {
    QSnmpSession::EngineIdDecision decision = QSnmpSession::EngineIdDecision::Allow;
    QList<QByteArray> seen;

    QSnmpSession::EngineIdCheck fn() {
        return [this](const QByteArray & engineId) {
            seen.append(engineId);
            return decision;
        };
    }
};

} // namespace

class TestSession : public QObject {
    Q_OBJECT

private slots:
    // ---- peekRequestId ---------------------------------------------

    void peekMatchesEncodedMessages() {
        Pdu pdu;
        pdu.type = PduType::GetRequest;
        pdu.requestId = 0x1234567;
        pdu.varbinds = {VarBind{sysDescr0, Value::null()}};
        const Message msg{Version::V2c, "public", pdu};
        const auto encoded = msg.encode();
        QVERIFY(encoded.has_value());
        QCOMPARE(peekRequestId(*encoded), std::optional<qint32>(0x1234567));
    }

    void peekHandlesNegativeAndSmallIds() {
        for (const qint32 id : {qint32(1), qint32(127), qint32(128), qint32(-1), qint32(0x7fffffff)}) {
            Pdu pdu;
            pdu.type = PduType::Response;
            pdu.requestId = id;
            const Message msg{Version::V2c, "c", pdu};
            const auto encoded = msg.encode();
            QVERIFY(encoded.has_value());
            QCOMPARE(peekRequestId(*encoded), std::optional<qint32>(id));
        }
    }

    void peekRejectsV1TrapAndGarbage() {
        TrapPduV1 trap;
        trap.enterprise = oid("1.3.6.1.4.1.42");
        trap.agentAddr = QHostAddress("192.0.2.1");
        const Message msg{Version::V1, "public", trap};
        const auto encoded = msg.encode();
        QVERIFY(encoded.has_value());
        QCOMPARE(peekRequestId(*encoded), std::nullopt);

        QCOMPARE(peekRequestId(QByteArray()), std::nullopt);
        QCOMPARE(peekRequestId(QByteArrayLiteral("notsnmp")), std::nullopt);
        QCOMPARE(peekRequestId(QByteArray(3, '\x30')), std::nullopt);
        // Truncations of a valid message must never crash or misparse.
        for (qsizetype len = 0; len < encoded->size(); ++len)
            static_cast<void>(peekRequestId(QByteArrayView(encoded->constData(), len)));
    }

    // ---- verbs ------------------------------------------------------

    void getReturnsValues() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.type != PduType::GetRequest || req.varbinds.size() != 1)
                return std::nullopt;
            return respond(m, {VarBind{req.varbinds[0].oid, Value::octetString(u"qsnmp test agent")}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 1);
        QCOMPARE(r->first().oid, sysDescr0);
        QCOMPARE(r->first().value.octetString(), std::optional<QByteArray>("qsnmp test agent"));
    }

    void getWorksOnV1() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            if (m.version != Version::V1)
                return std::nullopt; // wrong version: stay silent, test times out
            return respond(m, {VarBind{sysDescr0, Value::integer(7)}});
        });
        QSnmpSession session(configFor(agent, Version::V1));
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(r.has_value());
        QCOMPARE(r->first().value.integer(), std::optional<qint32>(7));
    }

    void getBulkEncodesBulkFields() {
        std::optional<Pdu> seen;
        FakeAgent agent([&seen](const Message & m) -> std::optional<Message> {
            seen = std::get<Pdu>(m.pdu);
            return respond(m, {VarBind{sysUpTime0, Value::timeTicks(42)}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.getBulk({sysDescr0}, 1, 25));
        QVERIFY(r.has_value());
        QVERIFY(seen.has_value());
        QCOMPARE(seen->type, PduType::GetBulkRequest);
        QCOMPARE(seen->nonRepeaters, 1);
        QCOMPARE(seen->maxRepetitions, 25);
    }

    void setEchoesVarbinds() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.type != PduType::SetRequest)
                return std::nullopt;
            return respond(m, req.varbinds);
        });
        QSnmpSession session(configFor(agent));

        const QList<VarBind> binds{VarBind{sysDescr0, Value::octetString(u"new name")}};
        const auto r = waitFor(session.set(binds));
        QVERIFY(r.has_value());
        QCOMPARE(*r, binds);
    }

    // ---- error mapping ----------------------------------------------

    void agentErrorMapsToTypedError() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            return respond(m, req.varbinds, ErrorStatus::NoSuchName, 2);
        });
        QSnmpSession session(configFor(agent));

        const Oid second = oid("1.3.6.1.2.1.1.5.0");
        const auto r = waitFor(session.get({sysDescr0, second}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::NoSuchName);
        QCOMPARE(r.error().errorIndex(), 2);
        QCOMPARE(r.error().errorOid(), std::optional<Oid>(second)); // 1-based resolution
    }

    void v2cExceptionsAreValuesNotErrors() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            return respond(m, {VarBind{req.varbinds[0].oid, Value::noSuchObject()},
                               VarBind{req.varbinds[1].oid, Value::integer(1)}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.get({sysDescr0, sysUpTime0}));
        QVERIFY(r.has_value()); // exceptions must NOT fail the request
        QCOMPARE(r->size(), 2);
        QVERIFY(r->at(0).value.isException());
        QCOMPARE(r->at(0).value.type(), Value::Type::NoSuchObject);
        QVERIFY(!r->at(1).value.isException());
    }

    void timeoutSurfacesAsTransportError() {
        FakeAgent agent([](const Message &) { return std::nullopt; }); // silent
        auto cfg = configFor(agent);
        cfg.retry = {40ms, 1};
        QSnmpSession session(cfg);

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Transport);
        QVERIFY(r.error().isTimeout());
        QCOMPARE(agent.received(), 2); // initial + 1 retransmission
    }

    void communityMismatchDroppedThenGenuineWins() {
        // The injection-DoS scenario: an attacker-style wrong-community
        // response arrives FIRST (correlated id, right source), then the
        // genuine one. The request must succeed with the genuine payload —
        // the bogus datagram is discarded per RFC 1157 §4.1 step 3 without
        // consuming the pending entry.
        QUdpSocket raw;
        QVERIFY(raw.bind(QHostAddress::LocalHost, 0));
        QObject::connect(&raw, &QUdpSocket::readyRead, &raw, [&raw] {
            while (raw.hasPendingDatagrams()) {
                const QNetworkDatagram d = raw.receiveDatagram();
                const auto m = Message::decode(d.data());
                if (!m)
                    continue;
                Message bogus = respond(*m, {VarBind{sysDescr0, Value::integer(666)}});
                bogus.community = "wrong";
                const auto bogusBytes = bogus.encode();
                Q_ASSERT(bogusBytes.has_value());
                raw.writeDatagram(*bogusBytes, d.senderAddress(), d.senderPort());

                const Message genuine = respond(*m, {VarBind{sysDescr0, Value::integer(42)}});
                const auto genuineBytes = genuine.encode();
                Q_ASSERT(genuineBytes.has_value());
                raw.writeDatagram(*genuineBytes, d.senderAddress(), d.senderPort());
            }
        });

        QSnmpSessionConfig cfg;
        cfg.target = {QHostAddress(QHostAddress::LocalHost), raw.localPort()};
        cfg.bindAddress = QHostAddress::LocalHost;
        cfg.retry = {500ms, 0};
        QSnmpSession session(cfg);

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.integer(), std::optional<qint32>(42)); // the genuine one
        QCOMPARE(session.transport().stats().droppedFiltered, quint64(1));
        QCOMPARE(session.transport().stats().matched, quint64(1));
    }

    void communityMismatchNeverAbortsRequest() {
        // Only wrong-community responses arrive: the request must run out
        // its full timeout budget (NOT fail fast with a typed error — that
        // was the rejected deviation, an injection-DoS vector).
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            Message reply = respond(m, std::get<Pdu>(m.pdu).varbinds);
            reply.community = "other";
            return reply;
        });
        auto cfg = configFor(agent);
        cfg.retry = {40ms, 1};
        QSnmpSession session(cfg);

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QVERIFY(r.error().isTimeout()); // exhausted budget, not aborted
        QCOMPARE(agent.received(), 2);  // both attempts went out
        QVERIFY(session.transport().stats().droppedFiltered >= 1);
        QCOMPARE(session.transport().stats().matched, quint64(0));
    }

    void peekCommunityExtractsShallowly() {
        Pdu pdu;
        pdu.type = PduType::Response;
        pdu.requestId = 5;
        const auto encoded = Message{Version::V2c, "s3cret", pdu}.encode();
        QVERIFY(encoded.has_value());
        QCOMPARE(peekCommunity(*encoded), std::optional<QByteArrayView>(QByteArrayView("s3cret")));
        QCOMPARE(peekCommunity(QByteArrayLiteral("junk")), std::nullopt);
        QCOMPARE(peekCommunity(QByteArray()), std::nullopt);
        // Truncations must never crash or misparse.
        for (qsizetype len = 0; len < encoded->size(); ++len)
            static_cast<void>(peekCommunity(QByteArrayView(encoded->constData(), len)));
    }

    void getBulkRejectedOnV1Session() {
        // CX-1 decision: explicit typed rejection, no silent downgrade.
        FakeAgent agent([](const Message &) { return std::nullopt; });
        QSnmpSession session(configFor(agent, Version::V1));
        const auto r = waitFor(session.getBulk({sysDescr0}, 0, 10));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
        QVERIFY(r.error().text().contains(QStringLiteral("GetBulk")));
        QCOMPARE(agent.received(), 0); // rejected before any send
    }

    void malformedResponseIsCleanDecodeError() {
        // RB-12: a response whose request-id correlates (the shallow peek
        // succeeds) but whose body is not valid BER must surface as a
        // typed Decode error on the right request — not hang, not crash.
        QUdpSocket raw;
        QVERIFY(raw.bind(QHostAddress::LocalHost, 0));
        QObject::connect(&raw, &QUdpSocket::readyRead, &raw, [&raw] {
            while (raw.hasPendingDatagrams()) {
                const QNetworkDatagram d = raw.receiveDatagram();
                const auto id = peekRequestId(d.data());
                if (!id)
                    continue;
                // SEQUENCE { INTEGER 1, OCTET STRING "public",
                //   [2] { INTEGER id, INTEGER 0, INTEGER 0,
                //         SEQUENCE { 0xFF 0x00 } } }   <- invalid TLV tag
                QByteArray reply;
                reply.append("\x02\x01\x01", 3);   // version v2c
                reply.append("\x04\x06public", 8); // community
                QByteArray pdu;
                pdu.append("\x02\x04", 2); // INTEGER, 4 octets
                QByteArray idBytes(4, Qt::Uninitialized);
                qToBigEndian(*id, idBytes.data());
                pdu.append(idBytes);
                pdu.append("\x02\x01\x00\x02\x01\x00", 6); // status, index
                pdu.append("\x30\x02\xff\x00", 4);         // garbage varbinds
                reply.append('\xa2');                      // [2] Response
                reply.append(char(pdu.size()));
                reply.append(pdu);
                QByteArray msg;
                msg.append('\x30'); // SEQUENCE
                msg.append(char(reply.size()));
                msg.append(reply);
                Q_ASSERT(peekRequestId(msg) == *id); // correlates...
                raw.writeDatagram(msg, d.senderAddress(), d.senderPort());
            }
        });

        QSnmpSessionConfig cfg;
        cfg.target = {QHostAddress(QHostAddress::LocalHost), raw.localPort()};
        cfg.bindAddress = QHostAddress::LocalHost;
        cfg.retry = {200ms, 0};
        QSnmpSession session(cfg);

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Decode); // ...but does not decode
        QVERIFY(r.error().decodeError().has_value());
        QCOMPARE(session.transport().stats().matched, quint64(1)); // delivered to the right request
        QCOMPARE(session.transport().pendingCount(), 0);
    }

    void nonResponsePduIsMismatch() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            Message reply = respond(m, {});
            std::get<Pdu>(reply.pdu).type = PduType::Report; // wrong PDU type
            return reply;
        });
        QSnmpSession session(configFor(agent));
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
    }

    // ---- getAll -----------------------------------------------------

    void getAllChunksAndMergesInOrder() {
        QList<qsizetype> sizes;
        FakeAgent agent([&sizes](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            sizes.append(req.varbinds.size());
            QList<VarBind> out;
            for (const VarBind & vb : req.varbinds)
                out.append(VarBind{vb.oid, Value::integer(static_cast<qint32>(vb.oid.arcs().back()))});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        QList<Oid> oids;
        for (quint64 i = 0; i < 5; ++i)
            oids.append(Oid{1, 3, 6, 1, 4, 1, 4242, 1, i});
        const auto r = waitFor(session.getAll(oids, {.maxPerRequest = 2}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 5);
        for (qsizetype i = 0; i < r->size(); ++i) {
            QCOMPARE(r->at(i).oid, oids[i]);
            QCOMPARE(r->at(i).value.integer(), std::optional<qint32>(static_cast<qint32>(i)));
        }
        std::ranges::sort(sizes);
        QCOMPARE(sizes, (QList<qsizetype>{1, 2, 2}));
    }

    void getAllMergesOutOfOrderCompletions() {
        // The first chunk's first delivery is dropped, so its response
        // arrives only on retransmission — after the second chunk has long
        // completed. The merge must still restore request order.
        const Oid slow{1, 3, 6, 1, 4, 1, 4242, 2, 1};
        const Oid fast{1, 3, 6, 1, 4, 1, 4242, 2, 2};
        bool dropped = false;
        FakeAgent agent([&dropped, slow](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.varbinds.first().oid == slow && !dropped) {
                dropped = true;
                return std::nullopt;
            }
            QList<VarBind> out;
            for (const VarBind & vb : req.varbinds)
                out.append(VarBind{vb.oid, Value::integer(static_cast<qint32>(vb.oid.arcs().back()))});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.getAll({slow, fast}, {.maxPerRequest = 1}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
        QCOMPARE(r->at(0).oid, slow);
        QCOMPARE(r->at(1).oid, fast);
        QVERIFY(dropped);
    }

    void getAllRecoversFromTooBigByHalving() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.varbinds.size() > 2)
                return respond(m, {}, ErrorStatus::TooBig);
            QList<VarBind> out;
            for (const VarBind & vb : req.varbinds)
                out.append(VarBind{vb.oid, Value::integer(1)});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        QList<Oid> oids;
        for (quint64 i = 0; i < 8; ++i)
            oids.append(Oid{1, 3, 6, 1, 4, 1, 4242, 3, i});
        const auto r = waitFor(session.getAll(oids, {.maxPerRequest = 8}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 8);
        for (qsizetype i = 0; i < 8; ++i)
            QCOMPARE(r->at(i).oid, oids[i]);
        // 8 (tooBig) → 4+4 (tooBig ×2) → 2+2+2+2 (answered): 7 requests.
        QCOMPARE(agent.received(), 7);
    }

    void getAllSurfacesSingleOidTooBig() {
        FakeAgent agent(
            [](const Message & m) -> std::optional<Message> { return respond(m, {}, ErrorStatus::TooBig); });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.getAll({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::TooBig);
    }

    void getAllFailsOnHardErrorAndKeepsRootCause() {
        const Oid bad{1, 3, 6, 1, 4, 1, 4242, 4, 2};
        FakeAgent agent([bad](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            for (const VarBind & vb : req.varbinds)
                if (vb.oid == bad)
                    return respond(m, req.varbinds, ErrorStatus::GenErr, 1);
            QList<VarBind> out;
            for (const VarBind & vb : req.varbinds)
                out.append(VarBind{vb.oid, Value::integer(1)});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        QList<Oid> oids;
        for (quint64 i = 0; i < 4; ++i)
            oids.append(Oid{1, 3, 6, 1, 4, 1, 4242, 4, i});
        const auto r = waitFor(session.getAll(oids, {.maxPerRequest = 1}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::GenErr);
        QVERIFY(!r.error().isCancelled());
    }

    void getAllPreservesPerVarbindExceptions() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            QList<VarBind> out;
            for (const VarBind & vb : req.varbinds)
                out.append(VarBind{vb.oid, vb.oid.arcs().back() == 1 ? Value::noSuchInstance() : Value::integer(7)});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        QList<Oid> oids;
        for (quint64 i = 0; i < 3; ++i)
            oids.append(Oid{1, 3, 6, 1, 4, 1, 4242, 5, i});
        const auto r = waitFor(session.getAll(oids, {.maxPerRequest = 2}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 3);
        QCOMPARE(r->at(1).value.type(), Value::Type::NoSuchInstance);
        QVERIFY(r->at(1).value.isException());
        QCOMPARE(r->at(0).value.integer(), std::optional<qint32>(7));
        QCOMPARE(r->at(2).value.integer(), std::optional<qint32>(7));
    }

    void getAllEmptyInputSendsNothing() {
        FakeAgent agent([](const Message &) -> std::optional<Message> { return std::nullopt; });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.getAll({}));
        QVERIFY(r.has_value());
        QVERIFY(r->isEmpty());
        QCOMPARE(agent.received(), 0);
    }

    // ---- walk -------------------------------------------------------

    void walkV2cCollectsSubtree() {
        // Subtree 1.3.6.1.2.1.2: five leaves; lexicographic successor table.
        const QList<VarBind> table{
            {oid("1.3.6.1.2.1.2.1.0"), Value::integer(1)},     {oid("1.3.6.1.2.1.2.2.1.1.1"), Value::integer(2)},
            {oid("1.3.6.1.2.1.2.2.1.1.2"), Value::integer(3)}, {oid("1.3.6.1.2.1.2.2.1.10.1"), Value::counter32(99)},
            {oid("1.3.6.1.2.1.2.3.0"), Value::integer(5)},     {oid("1.3.6.1.2.1.3.1.0"), Value::integer(6)}, // outside
        };
        int bulkCalls = 0;
        FakeAgent agent([&](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.type != PduType::GetBulkRequest)
                return std::nullopt;
            ++bulkCalls;
            QList<VarBind> out;
            qsizetype i = 0;
            while (i < table.size() && !(req.varbinds[0].oid < table[i].oid))
                ++i;
            for (qsizetype k = 0; k < 2 && i + k < table.size(); ++k) // 2 per batch -> several iterations
                out.append(table[i + k]);
            if (out.isEmpty())
                out.append(VarBind{table.last().oid, Value::endOfMibView()});
            return respond(m, std::move(out));
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walk(oid("1.3.6.1.2.1.2"), {.maxRepetitions = 2}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 5); // the five in-subtree leaves, not the sixth
        QCOMPARE(r->first().oid, table[0].oid);
        QCOMPARE(r->last().oid, table[4].oid);
        QVERIFY(bulkCalls >= 3);
    }

    void walkV1UsesGetNextAndStopsAtNoSuchName() {
        const QList<VarBind> table{
            {oid("1.3.6.1.2.1.1.1.0"), Value::octetString(u"a")},
            {oid("1.3.6.1.2.1.1.3.0"), Value::timeTicks(1)},
        };
        FakeAgent agent([&](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.type != PduType::GetNextRequest)
                return std::nullopt;
            for (const VarBind & vb : table)
                if (req.varbinds[0].oid < vb.oid)
                    return respond(m, {vb});
            // v1 end of MIB: noSuchName, index 1 (RFC 1157 §4.1.3)
            return respond(m, req.varbinds, ErrorStatus::NoSuchName, 1);
        });
        QSnmpSession session(configFor(agent, Version::V1));

        const auto r = waitFor(session.walk(oid("1.3.6.1.2.1.1")));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
    }

    void walkDetectsNonIncreasingOid() {
        FakeAgent agent([](const Message & m) -> std::optional<Message> {
            // Always returns the same OID: a looping agent.
            return respond(m, {VarBind{oid("1.3.6.1.2.1.2.1.0"), Value::integer(1)}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walk(oid("1.3.6.1.2.1.2")));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
        QVERIFY(r.error().text().contains(QStringLiteral("non-increasing")));
    }

    void walkFromOneArcPrefixRoot() {
        // A 1-arc root like "1" cannot itself appear as a BER varbind name
        // (X.690 packs the first two arcs into one octet) — walk must
        // normalize the initial cursor (to "1.0") instead of failing to
        // encode the request.
        const QList<VarBind> table{
            {oid("1.3.6.1.9.1"), Value::integer(1)},
            {oid("1.3.6.1.9.2"), Value::integer(2)},
        };
        FakeAgent agent([&](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            for (const VarBind & vb : table)
                if (req.varbinds[0].oid < vb.oid)
                    return respond(m, {vb});
            return respond(m, {VarBind{table.last().oid, Value::endOfMibView()}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walk(Oid{1}, {.maxRepetitions = 1}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
        QCOMPARE(r->first().oid, table[0].oid);
    }

    void walkRespectsMaxResults() {
        FakeAgent agent([n = quint64(0)](const Message & m) mutable -> std::optional<Message> {
            ++n; // endless increasing subtree
            return respond(m, {VarBind{Oid{1, 3, 6, 1, 9, n}, Value::counter64(n)}});
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walk(Oid{1, 3, 6, 1, 9}, {.maxRepetitions = 1, .maxResults = 4}));
        QVERIFY(r.has_value());
        QCOMPARE(r->size(), 4);
    }

    // ---- walkTable --------------------------------------------------

    void walkTableGroupsRowsAndColumns() {
        const Oid ifEntry = oid("1.3.6.1.2.1.2.2.1");
        FakeAgent agent(mibScript({
            {oid("1.3.6.1.2.1.2.2.1.1.1"), Value::integer(1)},
            {oid("1.3.6.1.2.1.2.2.1.1.2"), Value::integer(2)},
            {oid("1.3.6.1.2.1.2.2.1.2.1"), Value::octetString(u"eth0")},
            {oid("1.3.6.1.2.1.2.2.1.2.2"), Value::octetString(u"eth1")},
            {oid("1.3.6.1.2.1.2.2.1.10.1"), Value::counter32(100)},
            {oid("1.3.6.1.2.1.2.2.1.10.2"), Value::counter32(200)},
            {oid("1.3.6.1.2.1.2.3.0"), Value::integer(9)}, // outside the entry
        }));
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walkTable(ifEntry));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
        const QSnmpTableRow & first = r->at(0);
        QCOMPARE(first.index, Oid{1});
        QCOMPARE(first.indexDotted, QStringLiteral("1"));
        QCOMPARE(first.columns.size(), 3);
        QCOMPARE(first.columns.value(1).integer(), std::optional<qint32>(1));
        QCOMPARE(first.columns.value(2).octetString(), std::optional<QByteArray>("eth0"));
        QCOMPARE(first.columns.value(10).counter32(), std::optional<quint32>(100));
        const QSnmpTableRow & second = r->at(1);
        QCOMPARE(second.indexDotted, QStringLiteral("2"));
        QCOMPARE(second.columns.value(2).octetString(), std::optional<QByteArray>("eth1"));
        QCOMPARE(second.columns.value(10).counter32(), std::optional<quint32>(200));
    }

    void walkTableMultiArcIndexesAndSparseRows() {
        const Oid entry = oid("1.3.6.1.4.1.4242.7.1");
        FakeAgent agent(mibScript({
            {oid("1.3.6.1.4.1.4242.7.1.1.2"), Value::integer(2)},
            {oid("1.3.6.1.4.1.4242.7.1.1.10.1"), Value::integer(101)},
            {oid("1.3.6.1.4.1.4242.7.1.2.2"), Value::octetString(u"b")},
            {oid("1.3.6.1.4.1.4242.7.1.3"), Value::integer(77)}, // no index arcs: not a cell
            {oid("1.3.6.1.4.1.4242.9.0"), Value::integer(9)},    // outside the entry
        }));
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walkTable(entry));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
        QCOMPARE(r->at(0).indexDotted, QStringLiteral("2"));
        QCOMPARE(r->at(0).columns.size(), 2);
        QCOMPARE(r->at(1).index, (Oid{10, 1}));
        QCOMPARE(r->at(1).indexDotted, QStringLiteral("10.1"));
        QCOMPARE(r->at(1).columns.size(), 1); // sparse: column 2 has no cell for 10.1
        QCOMPARE(r->at(1).columns.value(1).integer(), std::optional<qint32>(101));
        QVERIFY(!r->at(1).columns.contains(2));
    }

    void walkTableDeclaredColumnsOnly() {
        const Oid entry = oid("1.3.6.1.4.1.4242.8.1");
        QList<VarBind> leaves;
        for (quint64 col = 1; col <= 4; ++col)
            for (quint64 row = 1; row <= 2; ++row)
                leaves.append({entry.appended(col).appended(row), Value::integer(static_cast<qint32>(col * 10 + row))});
        QList<Oid> cursors;
        FakeAgent agent([&cursors, inner = mibScript(leaves)](const Message & m) -> std::optional<Message> {
            cursors.append(std::get<Pdu>(m.pdu).varbinds[0].oid);
            return inner(m);
        });
        QSnmpSession session(configFor(agent));

        // Unsorted with a duplicate — normalized to columns {1, 3}.
        const auto r = waitFor(session.walkTable(entry, {.columns = {3, 1, 1}}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
        for (const QSnmpTableRow & row : *r) {
            QCOMPARE(row.columns.size(), 2);
            QVERIFY(row.columns.contains(1));
            QVERIFY(row.columns.contains(3));
        }
        QCOMPARE(r->at(0).columns.value(3).integer(), std::optional<qint32>(31));
        // Only the two declared column subtrees were ever probed.
        QVERIFY(!cursors.isEmpty());
        for (const Oid & cursor : cursors)
            QVERIFY(cursor.startsWith(entry.appended(1)) || cursor.startsWith(entry.appended(3)));
    }

    void walkTableWorksOnV1() {
        const Oid entry = oid("1.3.6.1.4.1.4242.6.1");
        // No leaf after the table: v1 end-of-mib is a noSuchName error.
        FakeAgent agent(mibScript({
            {oid("1.3.6.1.4.1.4242.6.1.1.1"), Value::integer(1)},
            {oid("1.3.6.1.4.1.4242.6.1.2.1"), Value::octetString(u"a")},
        }));
        QSnmpSession session(configFor(agent, Version::V1));

        const auto r = waitFor(session.walkTable(entry));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 1);
        QCOMPARE(r->at(0).indexDotted, QStringLiteral("1"));
        QCOMPARE(r->at(0).columns.size(), 2);
    }

    void walkTableColumnFailureKeepsRootCause() {
        const Oid entry = oid("1.3.6.1.4.1.4242.5.1");
        FakeAgent agent([entry, inner = mibScript({
                                    {oid("1.3.6.1.4.1.4242.5.1.1.1"), Value::integer(1)},
                                    {oid("1.3.6.1.4.1.4242.5.1.2.1"), Value::integer(2)},
                                })](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.varbinds[0].oid.startsWith(entry.appended(2)))
                return respond(m, req.varbinds, ErrorStatus::GenErr, 1);
            return inner(m);
        });
        QSnmpSession session(configFor(agent));

        const auto r = waitFor(session.walkTable(entry, {.columns = {1, 2}}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::GenErr);
        QVERIFY(!r.error().isCancelled());
    }

    void walkTableEmptyTable() {
        const Oid entry = oid("1.3.6.1.4.1.4242.4.1");
        FakeAgent agent(mibScript({
            {oid("1.3.6.1.4.1.4242.4.9.0"), Value::integer(9)}, // nothing under the entry
        }));
        QSnmpSession session(configFor(agent));

        const auto full = waitFor(session.walkTable(entry));
        QVERIFY(full.has_value());
        QVERIFY(full->isEmpty());
        const auto restricted = waitFor(session.walkTable(entry, {.columns = {1, 2}}));
        QVERIFY(restricted.has_value());
        QVERIFY(restricted->isEmpty());
    }

    // ---- inform sender ----------------------------------------------

    void informSenderPrependsStandardVarbindsAndAwaitsAck() {
        std::optional<Pdu> seen;
        FakeAgent receiver([&seen](const Message & m) -> std::optional<Message> {
            const Pdu & req = std::get<Pdu>(m.pdu);
            if (req.type != PduType::InformRequest)
                return std::nullopt;
            seen = req;
            return respond(m, req.varbinds); // RFC 3416 §4.2.7 ack
        });
        QSnmpSession session(configFor(receiver));

        const Oid linkDown = oid("1.3.6.1.6.3.1.1.5.3");
        const auto r = waitFor(session.sendInform(linkDown, {VarBind{sysDescr0, Value::integer(2)}}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QVERIFY(seen.has_value());
        QCOMPARE(seen->varbinds.size(), 3);
        QCOMPARE(seen->varbinds[0].oid, QSnmpSession::sysUpTimeInstance());
        QVERIFY(seen->varbinds[0].value.timeTicks().has_value());
        QCOMPARE(seen->varbinds[1].oid, QSnmpSession::snmpTrapOidInstance());
        QCOMPARE(seen->varbinds[1].value.oid(), std::optional<Oid>(linkDown));
        QCOMPARE(seen->varbinds[2].oid, sysDescr0);
    }

    void informSenderRetransmitsUntilTimeout() {
        FakeAgent receiver([](const Message &) { return std::nullopt; }); // never acks
        auto cfg = configFor(receiver);
        cfg.retry = {40ms, 2};
        QSnmpSession session(cfg);

        const auto r = waitFor(session.sendInform(oid("1.3.6.1.6.3.1.1.5.1"), {}));
        QVERIFY(!r.has_value());
        QVERIFY(r.error().isTimeout());
        QCOMPARE(receiver.received(), 3); // initial + 2 retransmissions
        QCOMPARE(session.transport().stats().retransmissions, quint64(2));
    }

    void informRejectedOnV1Session() {
        FakeAgent receiver([](const Message &) { return std::nullopt; });
        QSnmpSession session(configFor(receiver, Version::V1));
        const auto r = waitFor(session.sendInform(oid("1.3.6.1.6.3.1.1.5.1"), {}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
        QCOMPARE(receiver.received(), 0); // rejected before any send
    }

    // ---- trap listener ----------------------------------------------

    void trapListenerReceivesV2cTrap() {
        QSnmpTrapListener traps;
        QVERIFY(traps.start(QHostAddress::LocalHost, 0).has_value());

        const Oid coldStart = oid("1.3.6.1.6.3.1.1.5.1");
        Pdu pdu;
        pdu.type = PduType::TrapV2;
        pdu.requestId = 99;
        pdu.varbinds = {VarBind{QSnmpSession::sysUpTimeInstance(), Value::timeTicks(1234)},
                        VarBind{QSnmpSession::snmpTrapOidInstance(), Value::oid(coldStart)},
                        VarBind{sysDescr0, Value::octetString(u"booted")}};
        const Message msg{Version::V2c, "public", pdu};
        const auto encoded = msg.encode();
        QVERIFY(encoded.has_value());

        QUdpSocket sender;
        sender.writeDatagram(*encoded, QHostAddress::LocalHost, traps.localPort());

        const auto n = waitFor(traps.next());
        QVERIFY(n.has_value());
        QVERIFY(!n->isInform);
        QCOMPARE(n->version, Version::V2c);
        QCOMPARE(n->community, QByteArray("public"));
        QCOMPARE(n->trapOid, coldStart);
        QCOMPARE(n->sysUpTime, quint32(1234));
        QCOMPARE(n->varbinds.size(), 3);
    }

    void trapListenerReceivesV1Trap() {
        QSnmpTrapListener traps;
        QVERIFY(traps.start(QHostAddress::LocalHost, 0).has_value());

        TrapPduV1 trap;
        trap.enterprise = oid("1.3.6.1.4.1.42");
        trap.agentAddr = QHostAddress("192.0.2.1");
        trap.genericTrap = GenericTrap::EnterpriseSpecific;
        trap.specificTrap = 7;
        trap.timeStamp = 555;
        trap.varbinds = {VarBind{sysDescr0, Value::octetString(u"v1 box")}};
        const Message msg{Version::V1, "public", trap};
        const auto encoded = msg.encode();
        QVERIFY(encoded.has_value());

        QUdpSocket sender;
        sender.writeDatagram(*encoded, QHostAddress::LocalHost, traps.localPort());

        const auto n = waitFor(traps.next());
        QVERIFY(n.has_value());
        QCOMPARE(n->version, Version::V1);
        QVERIFY(n->v1.has_value());
        QCOMPARE(n->v1->specificTrap, 7);
        QCOMPARE(n->sysUpTime, quint32(555));
        // RFC 3584 §3.1: enterpriseSpecific -> enterprise.0.specific
        QCOMPARE(n->trapOid, oid("1.3.6.1.4.1.42.0.7"));
        QCOMPARE(n->varbinds.size(), 1);

        // generic linkUp(3) -> 1.3.6.1.6.3.1.1.5.4
        trap.genericTrap = GenericTrap::LinkUp;
        const auto encoded2 = Message{Version::V1, "public", trap}.encode();
        QVERIFY(encoded2.has_value());
        sender.writeDatagram(*encoded2, QHostAddress::LocalHost, traps.localPort());
        const auto n2 = waitFor(traps.next());
        QVERIFY(n2.has_value());
        QCOMPARE(n2->trapOid, oid("1.3.6.1.6.3.1.1.5.4"));
    }

    void trapListenerAcksInforms() {
        QSnmpTrapListener traps;
        QVERIFY(traps.start(QHostAddress::LocalHost, 0).has_value());

        // Send the inform through a session so the ack is verified by the
        // full retransmission machinery: success == ack arrived.
        QSnmpSessionConfig cfg;
        cfg.target = {QHostAddress(QHostAddress::LocalHost), traps.localPort()};
        cfg.bindAddress = QHostAddress::LocalHost;
        cfg.retry = {200ms, 1};
        QSnmpSession sender(cfg);

        const Oid linkDown = oid("1.3.6.1.6.3.1.1.5.3");
        auto informTask = sender.sendInform(linkDown, {VarBind{sysDescr0, Value::integer(1)}});

        const auto n = waitFor(traps.next());
        QVERIFY(n.has_value());
        QVERIFY(n->isInform);
        QCOMPARE(n->trapOid, linkDown);
        QCOMPARE(n->source.port, sender.transport().localPort());

        const auto acked = waitFor(informTask);
        QVERIFY2(acked.has_value(), qPrintable(acked ? QString() : acked.error().text()));
        QCOMPARE(traps.informsAcked(), quint64(1));
        QCOMPARE(sender.transport().stats().retransmissions, quint64(0)); // first ack, no retry needed
    }

    void trapListenerSkipsMalformedAndForeign() {
        QSnmpTrapListener traps;
        QVERIFY(traps.start(QHostAddress::LocalHost, 0).has_value());

        QUdpSocket sender;
        sender.writeDatagram(QByteArrayLiteral("not snmp at all"), QHostAddress::LocalHost, traps.localPort());

        Pdu get;
        get.type = PduType::GetRequest;
        get.requestId = 1;
        const auto stray = Message{Version::V2c, "public", get}.encode();
        QVERIFY(stray.has_value());
        sender.writeDatagram(*stray, QHostAddress::LocalHost, traps.localPort());

        Pdu trap;
        trap.type = PduType::TrapV2;
        trap.varbinds = {VarBind{QSnmpSession::snmpTrapOidInstance(), Value::oid(oid("1.3.6.1.6.3.1.1.5.1"))}};
        const auto real = Message{Version::V2c, "public", trap}.encode();
        QVERIFY(real.has_value());
        sender.writeDatagram(*real, QHostAddress::LocalHost, traps.localPort());

        // next() must skip the garbage and the stray GetRequest, then
        // deliver the actual trap.
        const auto n = waitFor(traps.next());
        QVERIFY(n.has_value());
        QCOMPARE(n->trapOid, oid("1.3.6.1.6.3.1.1.5.1"));
        QCOMPARE(traps.malformedCount(), quint64(1));
        QCOMPARE(traps.ignoredCount(), quint64(1));
    }

    // ---- v3 engine ID: accessor and check (against QSnmpAgent) ------

    void v3EngineInfoShowsAgentEngine() {
        LocalAgent agent;
        QSnmpSession session(v3ConfigFor(agent.endpoint()));
        QVERIFY(session.engineId().isEmpty());
        QCOMPARE(session.engineInfo(), QSnmpEngineInfo{});

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.octetString(), std::optional<QByteArray>("qsnmp agent"));

        QVERIFY(!agent.engineId().isEmpty());
        QCOMPARE(session.engineId(), agent.engineId());
        const QSnmpEngineInfo info = session.engineInfo();
        QVERIFY(info.discovered);
        QVERIFY(info.timeSynced);
        QCOMPARE(info.engineId, agent.engineId());
        QCOMPARE(info.boots, qint32(agent.boots()));
        QVERIFY(info.time >= 0);
        QVERIFY(qAbs(info.time - agent.agent().engineIdentity()->engineTime()) <= 2);
    }

    void v3EngineIdCheckAllowLetsRequestsThrough() {
        LocalAgent agent;
        QSnmpSession session(v3ConfigFor(agent.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(check.seen, QList<QByteArray>{agent.engineId()});
        QCOMPARE(session.engineId(), agent.engineId());

        // Discovery is cached: no second check while the engine stays.
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        QCOMPARE(check.seen.size(), 1);
    }

    void v3EngineIdCheckRefusalSendsNothingAuthenticated() {
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check{QSnmpSession::EngineIdDecision::Refuse, {}};
        session.setEngineIdCheck(check.fn());

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(r.error().refusedEngineId(), agent.engineId());
        QVERIFY(!r.error().isTimeout());
        QVERIFY(!r.error().usmStat().has_value());
        QCOMPARE(check.seen, QList<QByteArray>{agent.engineId()});

        // On the wire: the discovery probe and nothing else. The agent saw
        // that one datagram and answered it with the discovery Report; no
        // authenticated message reached it (no digest checked, no clock
        // Report, no response served).
        QCOMPARE(wire.sentCount(), 1);
        QCOMPARE(wire.probesSent(), 1);
        QCOMPARE(wire.authenticatedSent(), 0);
        QCOMPARE(agent.stats().received, quint64(1));
        QCOMPARE(agent.stats().usmStat(usm::UsmStat::UnknownEngineIds), quint32(1));
        QCOMPARE(agent.stats().usmStat(usm::UsmStat::WrongDigests), quint32(0));
        QCOMPARE(agent.stats().usmStat(usm::UsmStat::NotInTimeWindows), quint32(0));
        QCOMPARE(agent.stats().responded, quint64(1)); // the Report

        // The refused engine is not kept: the next request discovers and
        // asks again.
        QVERIFY(session.engineId().isEmpty());
        QVERIFY(!session.engineInfo().discovered);
        const auto again = waitFor(session.get({sysDescr0}));
        QVERIFY(!again.has_value());
        QCOMPARE(again.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(check.seen.size(), 2);
        QCOMPARE(wire.probesSent(), 2);
        QCOMPARE(wire.authenticatedSent(), 0);

        // Once the check allows, the same session goes through.
        check.decision = QSnmpSession::EngineIdDecision::Allow;
        const auto allowed = waitFor(session.get({sysDescr0}));
        QVERIFY2(allowed.has_value(), qPrintable(allowed ? QString() : allowed.error().text()));
        QCOMPARE(check.seen.size(), 3);
        QCOMPARE(wire.probesSent(), 3);
        QVERIFY(wire.authenticatedSent() >= 2); // time sync + the request
    }

    void v3EngineIdCheckRefusalFailsConcurrentRequests() {
        // getAll runs its chunks concurrently: every chunk needs the
        // engine, and none may send an authenticated message.
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check{QSnmpSession::EngineIdDecision::Refuse, {}};
        session.setEngineIdCheck(check.fn());

        const auto r = waitFor(session.getAll({sysDescr0, sysUpTime0, sysDescr0}, {.maxPerRequest = 1}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        // Every chunk probed. getAll stops the other chunks at the first
        // failure, so not every chunk necessarily reaches its check; each
        // check that ran saw the agent's engine and refused it.
        QCOMPARE(wire.probesSent(), 3);
        QVERIFY(!check.seen.isEmpty());
        QVERIFY(std::ranges::all_of(check.seen, [&agent](const QByteArray & id) { return id == agent.engineId(); }));
        QCOMPARE(wire.authenticatedSent(), 0);
        QCOMPARE(wire.sentCount(), wire.probesSent());
        QVERIFY(session.engineId().isEmpty());
    }

    void v3ConcurrentFirstRequestsAreEachChecked() {
        // Independent requests started together each discover, and each
        // discovery is checked and refused (unlike getAll chunks, these do
        // not stop one another).
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check{QSnmpSession::EngineIdDecision::Refuse, {}};
        session.setEngineIdCheck(check.fn());

        auto a = session.get({sysDescr0});
        auto b = session.get({sysUpTime0});
        auto c = session.getNext({sysDescr0});
        for (auto * task : {&a, &b, &c}) {
            const auto r = waitFor(*task);
            QVERIFY(!r.has_value());
            QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        }
        QCOMPARE(check.seen, (QList<QByteArray>{agent.engineId(), agent.engineId(), agent.engineId()}));
        QCOMPARE(wire.probesSent(), 3);
        QCOMPARE(wire.sentCount(), 3);
        QCOMPARE(wire.authenticatedSent(), 0);
    }

    void v3EngineIdCheckRefusesChangedEngine() {
        // Trust on first use: pin the first engine ID, refuse any other.
        LocalAgent agent; // ephemeral identity: a restart changes the engine ID
        RecordingRelay wire(agent.endpoint());
        PinningCheck pin;

        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        session.setEngineIdCheck(pin.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray first = agent.engineId();
        QCOMPARE(pin.pinned, first);

        QVERIFY(agent.restart());
        const QByteArray second = agent.engineId();
        QVERIFY(second != first);

        // Same session, same address: the cached engine is gone, the agent
        // answers usmStatsUnknownEngineIDs, the session rediscovers, and
        // the check sees (and refuses) the new engine ID.
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(r.error().refusedEngineId(), second);
        QCOMPARE(pin.seen, (QList<QByteArray>{first, second}));
        QVERIFY(session.engineId().isEmpty());

        // A fresh session against the same address refuses it too.
        QSnmpSession fresh(v3ConfigFor(wire.endpoint()));
        fresh.setEngineIdCheck(pin.fn());
        const auto r2 = waitFor(fresh.get({sysDescr0}));
        QVERIFY(!r2.has_value());
        QCOMPARE(r2.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(pin.seen, (QList<QByteArray>{first, second, second}));

        // Nothing authenticated was ever addressed to the new engine.
        QCOMPARE(wire.authenticatedSent(second), 0);
        QCOMPARE(agent.stats().usmStat(usm::UsmStat::WrongDigests), quint32(0));
    }

    void v3MutableLambdaPinRefusesChangedEngine() {
        // Trust on first use with the pin held inside the callable itself:
        // the session must call the stored check, not a fresh copy of it.
        LocalAgent agent;
        QSnmpSession session(v3ConfigFor(agent.endpoint()));
        session.setEngineIdCheck([pin = QByteArray()](const QByteArray & engineId) mutable {
            if (pin.isEmpty())
                pin = engineId;
            return engineId == pin ? QSnmpSession::EngineIdDecision::Allow : QSnmpSession::EngineIdDecision::Refuse;
        });
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());

        QVERIFY(agent.restart());
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(r.error().refusedEngineId(), agent.engineId());
    }

    void v3EngineIdCheckMayReplaceItself() {
        // The running check replaces itself, then still reads its own
        // capture: it must stay alive until it returns. Its answer stands
        // for this discovery; the replacement checks the next one.
        LocalAgent agent;
        QSnmpSession session(v3ConfigFor(agent.endpoint()));
        RecordingCheck replacement{QSnmpSession::EngineIdDecision::Refuse, {}};
        int firstCalls = 0;
        session.setEngineIdCheck([&session, &replacement, &firstCalls,
                                  verdict = QByteArray("allow")](const QByteArray &) {
            ++firstCalls;
            session.setEngineIdCheck(replacement.fn());
            return verdict == "allow" ? QSnmpSession::EngineIdDecision::Allow : QSnmpSession::EngineIdDecision::Refuse;
        });
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(firstCalls, 1);
        QVERIFY(replacement.seen.isEmpty());

        QVERIFY(agent.restart());
        const auto r2 = waitFor(session.get({sysDescr0}));
        QVERIFY(!r2.has_value());
        QCOMPARE(r2.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(firstCalls, 1);
        QCOMPARE(replacement.seen, QList<QByteArray>{agent.engineId()});
    }

    void v3SettingTheCheckDropsTheDiscoveredEngine() {
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        QVERIFY(waitFor(session.get({sysDescr0})).has_value()); // discovered with no check
        QCOMPARE(session.engineId(), agent.engineId());
        const qsizetype authenticatedBefore = wire.authenticatedSent();

        // A check installed after discovery sees the engine: the cached one
        // is dropped at once and nothing authenticated goes out unchecked.
        RecordingCheck refuse{QSnmpSession::EngineIdDecision::Refuse, {}};
        session.setEngineIdCheck(refuse.fn());
        QVERIFY(session.engineId().isEmpty());
        QVERIFY(!session.engineInfo().discovered);
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(refuse.seen, QList<QByteArray>{agent.engineId()});
        QCOMPARE(wire.probesSent(), 2);
        QCOMPARE(wire.authenticatedSent(), authenticatedBefore);

        // Replacing it does the same: one more discovery, seen by the new check.
        RecordingCheck allow;
        session.setEngineIdCheck(allow.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        QCOMPARE(allow.seen, QList<QByteArray>{agent.engineId()});
        QCOMPARE(wire.probesSent(), 3);

        // Clearing it drops the engine too; then every engine is allowed.
        session.setEngineIdCheck({});
        QVERIFY(session.engineId().isEmpty());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        QCOMPARE(wire.probesSent(), 4);
        QCOMPARE(allow.seen.size(), 1);
    }

    void v3ResyncAfterRebootKeepsAllowedEngine() {
        // A reboot that keeps the identity bumps boots: the session resyncs
        // on the signed notInTimeWindows Report. That is not a discovery,
        // so the check is not asked again.
        LocalAgent agent(/*persistIdentity=*/true);
        QSnmpSession session(v3ConfigFor(agent.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());

        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray engineId = agent.engineId();
        QCOMPARE(session.engineInfo().boots, qint32(1));

        QVERIFY(agent.restart());
        QCOMPARE(agent.engineId(), engineId);
        QCOMPARE(agent.boots(), quint32(2));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(session.engineInfo().boots, qint32(2));
        QCOMPARE(session.engineId(), engineId);
        QCOMPARE(check.seen, QList<QByteArray>{engineId});
    }

    // ---- Reports from another engine (the engine changed under the session)

    void v3ForeignEngineReportRefusedByPin_data() {
        QTest::addColumn<int>("stat");
        // pysnmp's answer for a message addressed to an engine ID it no
        // longer has; and a counter the response filter admits only
        // because the engine ID differs.
        QTest::newRow("unknownUserNames") << int(usm::UsmStat::UnknownUserNames);
        QTest::newRow("wrongDigests") << int(usm::UsmStat::WrongDigests);
        QTest::newRow("notInTimeWindows") << int(usm::UsmStat::NotInTimeWindows);
    }

    void v3ForeignEngineReportRefusedByPin() {
        QFETCH(int, stat);
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        PinningCheck pin;
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        session.setEngineIdCheck(pin.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray first = agent.engineId();

        QVERIFY(agent.restart());
        const QByteArray second = agent.engineId();
        QVERIFY(second != first);
        // Messages for the old engine get a Report naming the new one.
        wire.setInterceptor([first, second, stat](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || msg->usm.engineId != first)
                return std::nullopt;
            return usmReport(*msg, static_cast<usm::UsmStat>(stat), second);
        });
        const qsizetype probesBefore = wire.probesSent();

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::EngineIdRefused);
        QCOMPARE(r.error().refusedEngineId(), second);
        QCOMPARE(pin.seen, (QList<QByteArray>{first, second}));
        QCOMPARE(wire.intercepted(), 1);
        QCOMPARE(wire.probesSent(), probesBefore + 1); // the rediscovery
        QCOMPARE(wire.authenticatedSent(second), 0);
        QVERIFY(session.engineId().isEmpty());
    }

    void v3ForeignEngineReportAllowedRediscovers_data() {
        QTest::addColumn<int>("stat");
        QTest::newRow("unknownUserNames") << int(usm::UsmStat::UnknownUserNames);
        // Unauthenticated, so its clock must never be adopted.
        QTest::newRow("notInTimeWindows") << int(usm::UsmStat::NotInTimeWindows);
    }

    void v3ForeignEngineReportAllowedRediscovers() {
        QFETCH(int, stat);
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray first = agent.engineId();

        QVERIFY(agent.restart());
        const QByteArray second = agent.engineId();
        wire.setInterceptor([first, second, stat](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || msg->usm.engineId != first)
                return std::nullopt;
            return usmReport(*msg, static_cast<usm::UsmStat>(stat), second, 999, 99999);
        });
        const qsizetype probesBefore = wire.probesSent();

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.octetString(), std::optional<QByteArray>("qsnmp agent"));
        QCOMPARE(check.seen, (QList<QByteArray>{first, second}));
        QCOMPARE(session.engineId(), second);
        QCOMPARE(session.engineInfo().boots, qint32(agent.boots())); // not the forged Report's 999
        QCOMPARE(wire.intercepted(), 1);
        QCOMPARE(wire.probesSent(), probesBefore + 1);
    }

    void v3ForeignReportEngineIdIsNotUsed() {
        // The agent keeps its identity; one request gets a forged Report
        // naming another engine (and carrying a forged clock). The session
        // rediscovers, and only the probe's answer reaches the check.
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        PinningCheck pin;
        session.setEngineIdCheck(pin.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray engineId = agent.engineId();

        const QByteArray forged = QByteArrayLiteral("\x80\x00\x7e\xd9\x05forged-engine");
        bool forgedOnce = false;
        wire.setInterceptor([forged, &forgedOnce](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || isTimeSync(*msg) || forgedOnce)
                return std::nullopt;
            forgedOnce = true;
            return usmReport(*msg, usm::UsmStat::UnknownUserNames, forged, 999, 99999);
        });

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(pin.seen, (QList<QByteArray>{engineId, engineId}));
        QCOMPARE(session.engineId(), engineId);
        QCOMPARE(session.engineInfo().boots, qint32(agent.boots()));
        QCOMPARE(wire.probesSent(), 2);
        QCOMPARE(wire.authenticatedSent(forged), 0);
    }

    void v3TimeSyncStartsOverWhenEngineDropped() {
        // While a request waits for its time-sync reply, the engine is
        // dropped (installing a check does that). The reply must not be
        // applied to the dropped engine: the request starts over from
        // discovery, which the new check sees, and succeeds.
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSessionConfig cfg = v3ConfigFor(wire.endpoint());
        cfg.retry = {3s, 0}; // the held message must not time out
        QSnmpSession session(cfg);
        std::optional<QByteArray> heldSync;
        wire.setInterceptor([&heldSync](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || !isTimeSync(*msg) || heldSync)
                return std::nullopt;
            heldSync = d;
            return QByteArray(); // hold the first time-sync message
        });

        auto request = session.get({sysDescr0});
        QTRY_VERIFY(heldSync.has_value());
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());
        wire.forwardToAgent(*heldSync);

        const auto r = waitFor(request);
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(wire.probesSent(), 2);
        QCOMPARE(check.seen, QList<QByteArray>{agent.engineId()});
        QCOMPARE(session.engineId(), agent.engineId());
        QVERIFY(session.engineInfo().timeSynced);
    }

    void v3ReplyDecryptedWithTheKeyItsRequestUsed() {
        // The engine, and with it the privacy key, is dropped while an
        // encrypted request is outstanding; its reply is still decrypted
        // with the key the request was sent under.
        if (!crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        if (!crypto::aes128CfbStatus().available)
            QSKIP("AES-128-CFB unavailable in this OpenSSL");
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSessionConfig cfg = v3PrivConfigFor(wire.endpoint());
        cfg.retry = {3s, 0}; // the held message must not time out
        QSnmpSession session(cfg);
        QVERIFY(waitFor(session.get({sysDescr0})).has_value()); // discovery, sync, one encrypted exchange

        std::optional<QByteArray> held;
        wire.setInterceptor([&held](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = V3Message::decode(d);
            if (!msg || msg->securityLevel != SecurityLevel::AuthPriv || held)
                return std::nullopt;
            held = d;
            return QByteArray(); // hold the next encrypted request
        });
        auto request = session.get({sysDescr0});
        QTRY_VERIFY(held.has_value());
        session.setEngineIdCheck({}); // drops the engine and its keys
        QVERIFY(session.engineId().isEmpty());
        wire.forwardToAgent(*held);

        const auto r = waitFor(request);
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.octetString(), std::optional<QByteArray>("qsnmp agent"));
    }

    void v3StaleReplyClockIsNotAdopted_data() {
        QTest::addColumn<bool>("notInTimeWindows");
        QTest::newRow("notInTimeWindowsReport") << true;
        QTest::newRow("response") << false;
    }

    void v3StaleReplyClockIsNotAdopted() {
        // A request to the old engine is still outstanding when another
        // request moves the session to a new engine. The old engine's
        // signed reply then carries a clock that must not be written into
        // the new engine's state.
        QFETCH(bool, notInTimeWindows);
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSessionConfig cfg = v3ConfigFor(wire.endpoint());
        cfg.retry = {3s, 0}; // the held request must not time out
        QSnmpSession session(cfg);
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray first = agent.engineId();
        QVERIFY(agent.restart());
        const QByteArray second = agent.engineId();

        std::optional<V3Message> held;
        wire.setInterceptor([&held, first](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || isTimeSync(*msg) || msg->usm.engineId != first ||
                msg->scopedPdu()->pdu.varbinds.first().oid != sysUpTime0)
                return std::nullopt;
            held = *msg;
            return QByteArray(); // hold it
        });
        auto stale = session.get({sysUpTime0});
        QTRY_VERIFY(held.has_value());

        QVERIFY(waitFor(session.get({sysDescr0})).has_value()); // rediscovers the new engine
        QCOMPARE(session.engineId(), second);
        const qint32 boots = session.engineInfo().boots;
        QVERIFY(boots != 777);

        wire.replyToSession(signedReply(*held, first, notInTimeWindows, 777, 7777));
        const auto r = waitFor(stale);
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(session.engineId(), second);
        QCOMPARE(session.engineInfo().boots, boots);
    }

    void v3SameEngineReportKeepsCurrentHandling() {
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray engineId = agent.engineId();

        auto stat = usm::UsmStat::UnknownUserNames;
        wire.setInterceptor([engineId, &stat](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || isTimeSync(*msg))
                return std::nullopt;
            return usmReport(*msg, stat, engineId);
        });

        // An identity-level Report from the same engine: a security error,
        // no rediscovery.
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Security);
        QCOMPARE(r.error().usmStat(), std::optional<usm::UsmStat>(usm::UsmStat::UnknownUserNames));
        QCOMPARE(wire.probesSent(), 1);
        QCOMPARE(check.seen.size(), 1);
        QCOMPARE(session.engineId(), engineId);

        // An unauthenticated wrongDigests Report from the same engine is
        // still dropped by the response filter: the request times out.
        stat = usm::UsmStat::WrongDigests;
        const quint64 filteredBefore = session.transport().stats().droppedFiltered;
        const auto t = waitFor(session.get({sysDescr0}));
        QVERIFY(!t.has_value());
        QVERIFY(t.error().isTimeout());
        QVERIFY(session.transport().stats().droppedFiltered > filteredBefore);
        QCOMPARE(wire.probesSent(), 1);
        QCOMPARE(check.seen.size(), 1);
    }

    void v3AlternatingEnginesGiveUp_data() {
        QTest::addColumn<bool>("interceptSync");
        QTest::addColumn<int>("probes");
        // The request after rediscovery meets the old engine again: the
        // request's single rediscovery is spent.
        QTest::newRow("request") << false << 1;
        // The time sync after rediscovery meets the old engine: the sync's
        // single restart is spent.
        QTest::newRow("timeSync") << true << 2;
    }

    void v3AlternatingEnginesGiveUp() {
        QFETCH(bool, interceptSync);
        QFETCH(int, probes);
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        const QByteArray first = agent.engineId();

        QVERIFY(agent.restart());
        const QByteArray second = agent.engineId();
        // Each intercepted message gets a Report from the engine it was not
        // addressed to: two engines answering in turn.
        wire.setInterceptor([first, second, interceptSync](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || isTimeSync(*msg) != interceptSync)
                return std::nullopt;
            return usmReport(*msg, usm::UsmStat::UnknownUserNames, msg->usm.engineId == first ? second : first);
        });
        const qsizetype probesBefore = wire.probesSent();

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch); // neither Security nor EngineIdRefused
        QCOMPARE(wire.probesSent(), probesBefore + probes);
        QCOMPARE(check.seen.size(), 1 + probes);
        QCOMPARE(wire.intercepted(), 2);
    }

    void v3EngineChangesAreBoundedPerRequest() {
        // Worst case on a fresh session: the time sync and the request both
        // keep meeting Reports from another engine. Every other time-sync
        // message and every request get one; the probes reach the agent.
        LocalAgent agent;
        RecordingRelay wire(agent.endpoint());
        QSnmpSession session(v3ConfigFor(wire.endpoint()));
        RecordingCheck check;
        session.setEngineIdCheck(check.fn());
        const QByteArray other = QByteArrayLiteral("\x80\x00\x7e\xd9\x05other-engine");
        int syncs = 0;
        wire.setInterceptor([other, &syncs](const QByteArray & d) -> std::optional<QByteArray> {
            const auto msg = authenticatedMessage(d);
            if (!msg || (isTimeSync(*msg) && ++syncs % 2 == 0))
                return std::nullopt;
            return usmReport(*msg, usm::UsmStat::UnknownUserNames, other);
        });

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
        // One restart of the time sync and one rediscovery for the request:
        // three discoveries and three checks in all, then the request gives up.
        QCOMPARE(wire.probesSent(), 3);
        QCOMPARE(check.seen, (QList<QByteArray>{agent.engineId(), agent.engineId(), agent.engineId()}));
        QCOMPARE(wire.intercepted(), 3);
        QCOMPARE(wire.authenticatedSent(other), 0);
    }

    void engineIdCheckIgnoredOnV1AndV2c() {
        LocalAgent agent;
        for (const Version version : {Version::V1, Version::V2c}) {
            QSnmpSessionConfig cfg;
            cfg.target = agent.endpoint();
            cfg.version = version;
            cfg.bindAddress = QHostAddress::LocalHost;
            cfg.retry = {300ms, 1};
            QSnmpSession session(cfg);
            RecordingCheck check{QSnmpSession::EngineIdDecision::Refuse, {}};
            session.setEngineIdCheck(check.fn());

            const auto r = waitFor(session.get({sysDescr0}));
            QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
            QCOMPARE(r->first().value.octetString(), std::optional<QByteArray>("qsnmp agent"));
            QVERIFY(check.seen.isEmpty());
            QVERIFY(session.engineId().isEmpty());
            QCOMPARE(session.engineInfo(), QSnmpEngineInfo{});
        }
    }

    // ---- cancellation ------------------------------------------------

    void cancellationFromAnotherThreadLooped() {
        // Directive evidence for the README thread-affinity claim at the
        // SESSION level (the transport-level twin lives in
        // test_transport.cpp): request_stop() from a real second thread
        // must settle a pending verb cleanly on the owning thread. Looped
        // with varied delays so the stop lands before the first await,
        // mid-await, and racing the event loop; run under TSan in
        // sanitizer CI.
        FakeAgent silent([](const Message &) { return std::nullopt; });
        auto cfg = configFor(silent);
        cfg.retry = {10s, 0};
        QSnmpSession session(cfg);

        constexpr std::array<int, 5> delaysMs{0, 1, 3, 10, 30};
        for (int i = 0; i < 25; ++i) {
            std::stop_source stop;
            auto task = session.get({sysDescr0}, stop.get_token());

            std::thread stopper([&stop, delay = delaysMs[static_cast<std::size_t>(i) % delaysMs.size()]] {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
                stop.request_stop();
            });
            const auto r = waitFor(task);
            stopper.join();

            QVERIFY(!r.has_value());
            QVERIFY(r.error().isCancelled());
            QCOMPARE(session.transport().pendingCount(), 0);
        }
    }

    void walkCancelsPromptly() {
        FakeAgent agent([n = quint64(0)](const Message & m) mutable -> std::optional<Message> {
            ++n; // endless subtree, never terminates on its own
            return respond(m, {VarBind{Oid{1, 3, 6, 1, 9, n}, Value::integer(1)}});
        });
        QSnmpSession session(configFor(agent));

        std::stop_source stop;
        QTimer::singleShot(50, [&stop] { stop.request_stop(); });
        const auto r = waitFor(session.walk(Oid{1, 3, 6, 1, 9}, {.maxRepetitions = 1}, stop.get_token()));
        QVERIFY(!r.has_value());
        QVERIFY(r.error().isCancelled());
        QCOMPARE(session.transport().pendingCount(), 0);
    }
};

QTEST_GUILESS_MAIN(TestSession)
#include "test_session.moc"
