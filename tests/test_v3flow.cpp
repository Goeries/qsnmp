// SNMPv3 protocol-flow tests (task #12): engine discovery, timeliness
// sync and resynchronization, msgID correlation, Report→typed-error
// mapping, the authenticity response filter, and (when privacy is
// compiled) encrypted round trips — all against a scripted in-process
// authoritative engine built from the same usm.hpp primitives.
#include <QtTest/QtTest>

#include <QNetworkDatagram>
#include <QUdpSocket>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/engineidentity.hpp>
#include <qsnmp/session.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;
using QtCoroutine::waitFor;

namespace {

const Oid sysDescr0{1, 3, 6, 1, 2, 1, 1, 1, 0};

// A scripted authoritative engine: performs real USM processing (engineID
// discovery Reports, timeliness checks, MAC verification, decryption) and
// delegates the data PDU to a script.
class FakeV3Engine {
public:
    using Script = std::function<Pdu(const Pdu &)>;

    explicit FakeV3Engine(Script script)
        : m_script(std::move(script)) {
        const bool ok = m_socket.bind(QHostAddress::LocalHost, 0);
        Q_ASSERT(ok);
        QObject::connect(&m_socket, &QUdpSocket::readyRead, &m_socket, [this] {
            while (m_socket.hasPendingDatagrams()) {
                const QNetworkDatagram d = m_socket.receiveDatagram();
                ++m_received;
                handle(d);
            }
        });
    }

    Endpoint endpoint() const {
        return {QHostAddress(QHostAddress::LocalHost), m_socket.localPort()};
    }

    void addUser(const QSnmpV3User & user) {
        m_user = user;
        deriveKeys();
    }

    void setEngineId(QByteArray id) {
        m_engineId = std::move(id);
        deriveKeys();
    }

    // Simulates a restart: new boots, time restarts.
    void reboot(qint32 newBoots) {
        m_boots = newBoots;
        m_time = 1;
    }

    QByteArray engineId() const {
        return m_engineId;
    }
    int received() const {
        return m_received;
    }
    int verifiedRequests() const {
        return m_verified;
    }
    int discoveryProbes() const {
        return m_probes;
    }
    int notInTimeWindowReports() const {
        return m_timeReports;
    }
    bool sendUnauthenticatedForgery = false; // inject a forged plain Response first
    qint32 advertisedMaxSize = 65507;

private:
    void deriveKeys() {
        if (m_engineId.isEmpty() || m_user.authProtocol == usm::AuthProtocol::None)
            return;
        m_authKey = usm::localizedKeyFromPassword(m_user.authPassword, m_engineId, m_user.authProtocol);
        if (m_user.privProtocol != usm::PrivProtocol::None)
            m_privKey = usm::localizedKeyFromPassword(m_user.privPassword, m_engineId, m_user.authProtocol);
    }

    void reply(V3Message msg, const Endpoint & to, SecurityLevel level) {
        msg.securityLevel = level;
        std::expected<QByteArray, Error> bytes;
        if (level == SecurityLevel::AuthPriv) {
            const auto enc = usm::encryptInMessage(msg, m_privKey, m_user.privProtocol, m_salt);
            Q_ASSERT(enc.has_value());
        }
        if (level != SecurityLevel::NoAuthNoPriv)
            bytes = usm::encodeSigned(std::move(msg), m_authKey, m_user.authProtocol);
        else
            bytes = msg.encode();
        Q_ASSERT(bytes.has_value());
        m_socket.writeDatagram(*bytes, to.address, to.port);
    }

    V3Message envelope(qint32 msgId, qint32 boots, qint32 time) const {
        V3Message msg;
        msg.msgId = msgId;
        msg.msgMaxSize = advertisedMaxSize;
        msg.usm.engineId = m_engineId;
        msg.usm.engineBoots = boots;
        msg.usm.engineTime = time;
        msg.usm.userName = m_user.userName;
        return msg;
    }

    static Pdu reportPdu(qint32 requestId, usm::UsmStat stat) {
        Pdu pdu;
        pdu.type = PduType::Report;
        pdu.requestId = requestId;
        pdu.varbinds = {VarBind{usm::usmStatsOid(stat), Value::counter32(1)}};
        return pdu;
    }

    void handle(const QNetworkDatagram & d) {
        const Endpoint from{d.senderAddress(), static_cast<quint16>(d.senderPort())};
        auto msg = V3Message::decode(d.data());
        if (!msg)
            return;

        // RFC 3414 §4: discovery — empty engineID gets an unauthenticated
        // usmStatsUnknownEngineIDs Report carrying ours.
        if (msg->usm.engineId.isEmpty()) {
            ++m_probes;
            const qint32 rid = msg->requestId().value_or(0);
            V3Message rsp = envelope(msg->msgId, m_boots, m_time);
            rsp.scopedPduData = ScopedPdu{m_engineId, {}, reportPdu(rid, usm::UsmStat::UnknownEngineIds)};
            reply(std::move(rsp), from, SecurityLevel::NoAuthNoPriv);
            return;
        }
        if (msg->usm.engineId != m_engineId) {
            const qint32 rid = msg->requestId().value_or(0);
            V3Message rsp = envelope(msg->msgId, m_boots, m_time);
            rsp.scopedPduData = ScopedPdu{m_engineId, {}, reportPdu(rid, usm::UsmStat::UnknownEngineIds)};
            reply(std::move(rsp), from, SecurityLevel::NoAuthNoPriv);
            return;
        }
        if (msg->usm.userName != m_user.userName) {
            const qint32 rid = msg->requestId().value_or(0);
            V3Message rsp = envelope(msg->msgId, m_boots, m_time);
            rsp.scopedPduData = ScopedPdu{m_engineId, {}, reportPdu(rid, usm::UsmStat::UnknownUserNames)};
            reply(std::move(rsp), from, SecurityLevel::NoAuthNoPriv);
            return;
        }

        if (msg->securityLevel != SecurityLevel::NoAuthNoPriv) {
            if (!usm::verify(d.data(), m_authKey, m_user.authProtocol).has_value())
                return; // wrong digest: drop (a real engine may also Report)
            ++m_verified;
            // RFC 3414 §3.2 step 7: timeliness.
            if (msg->usm.engineBoots != m_boots || std::abs(msg->usm.engineTime - m_time) > 150) {
                ++m_timeReports;
                const qint32 rid = msg->requestId().value_or(0);
                V3Message rsp = envelope(msg->msgId, m_boots, m_time);
                rsp.scopedPduData = ScopedPdu{m_engineId, {}, reportPdu(rid, usm::UsmStat::NotInTimeWindows)};
                reply(std::move(rsp), from, SecurityLevel::AuthNoPriv); // signed, the flow must verify it
                return;
            }
        }
        if (msg->isEncrypted()) {
            const auto dec = usm::decryptInMessage(*msg, m_privKey, m_user.privProtocol);
            Q_ASSERT(dec.has_value());
        }
        const ScopedPdu * sp = msg->scopedPdu();
        if (sp == nullptr)
            return;

        if (sendUnauthenticatedForgery) {
            // Off-path attacker simulation: correct msgID + source, claims
            // noAuthNoPriv, carries a bogus Response. Must be dropped by
            // the session's authenticity filter.
            Pdu forged;
            forged.type = PduType::Response;
            forged.requestId = sp->pdu.requestId;
            forged.varbinds = {VarBind{sysDescr0, Value::octetString(u"FORGED")}};
            V3Message bogus = envelope(msg->msgId, m_boots, m_time);
            bogus.scopedPduData = ScopedPdu{m_engineId, {}, std::move(forged)};
            reply(std::move(bogus), from, SecurityLevel::NoAuthNoPriv);
        }

        Pdu response = m_script ? m_script(sp->pdu) : Pdu{};
        response.type = PduType::Response;
        response.requestId = sp->pdu.requestId;
        V3Message rsp = envelope(msg->msgId, m_boots, m_time);
        rsp.scopedPduData = ScopedPdu{m_engineId, sp->contextName, std::move(response)};
        reply(std::move(rsp), from, msg->securityLevel);
    }

    QUdpSocket m_socket;
    Script m_script;
    QByteArray m_engineId = QByteArrayLiteral("\x80\x00\x13\x70\x05qsnmp-fake-engine");
    qint32 m_boots = 7;
    qint32 m_time = 100000;
    QSnmpV3User m_user;
    QByteArray m_authKey;
    QByteArray m_privKey;
    quint64 m_salt = 1;
    int m_received = 0;
    int m_verified = 0;
    int m_probes = 0;
    int m_timeReports = 0;
};

QSnmpV3User authUser() {
    QSnmpV3User user;
    user.userName = QByteArrayLiteral("qsnmp-user");
    user.authProtocol = usm::AuthProtocol::Sha1;
    user.authPassword = QByteArrayLiteral("authpass123");
    user.securityLevel = SecurityLevel::AuthNoPriv;
    return user;
}

QSnmpSessionConfig v3Config(const FakeV3Engine & engine, QSnmpV3User user) {
    QSnmpSessionConfig cfg;
    cfg.target = engine.endpoint();
    cfg.bindAddress = QHostAddress::LocalHost;
    cfg.retry = {200ms, 1};
    cfg.v3User = std::move(user);
    return cfg;
}

Pdu echoScript(const Pdu & request) {
    Pdu out;
    out.varbinds = request.varbinds;
    for (VarBind & vb : out.varbinds)
        vb.value = Value::integer(42);
    return out;
}

} // namespace

class TestV3Flow : public QObject {
    Q_OBJECT

private slots:
    void noAuthNoPrivDiscoversThenGets() {
        FakeV3Engine engine(echoScript);
        QSnmpV3User user;
        user.userName = QByteArrayLiteral("qsnmp-user");
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.integer(), std::optional<qint32>(42));
        QCOMPARE(engine.discoveryProbes(), 1);
        QCOMPARE(engine.received(), 2); // probe + request

        // The engine cache must persist: no second probe.
        const auto r2 = waitFor(session.get({sysDescr0}));
        QVERIFY(r2.has_value());
        QCOMPARE(engine.discoveryProbes(), 1);
        QCOMPARE(engine.received(), 3);
    }

    void authNoPrivSignsAndVerifies() {
        FakeV3Engine engine(echoScript);
        const QSnmpV3User user = authUser();
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        // Probe (unauth) + time-sync (signed, boots=0 → NotInTimeWindows
        // Report) + data request (signed): the engine verified two MACs.
        QCOMPARE(engine.discoveryProbes(), 1);
        QCOMPARE(engine.notInTimeWindowReports(), 1);
        QVERIFY(engine.verifiedRequests() >= 2);

        // Second request: no probe, no resync — straight through.
        const int before = engine.received();
        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        QCOMPARE(engine.received(), before + 1);
        QCOMPARE(engine.notInTimeWindowReports(), 1);
    }

    void resyncsOnceAfterEngineReboot() {
        FakeV3Engine engine(echoScript);
        const QSnmpV3User user = authUser();
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        QVERIFY(waitFor(session.get({sysDescr0})).has_value());
        QCOMPARE(engine.notInTimeWindowReports(), 1); // initial time sync

        engine.reboot(8); // boots advance: our cached timeline is stale
        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(engine.notInTimeWindowReports(), 2); // exactly one resync
    }

    void unknownUserSurfacesTypedSecurityError() {
        FakeV3Engine engine(echoScript);
        QSnmpV3User real = authUser();
        engine.addUser(real);
        QSnmpV3User wrong = real;
        wrong.userName = QByteArrayLiteral("nobody");
        QSnmpSession session(v3Config(engine, wrong));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Security);
        QCOMPARE(r.error().usmStat(), std::optional<usm::UsmStat>(usm::UsmStat::UnknownUserNames));
    }

    void forgedPlainResponseIsDroppedGenuineWins() {
        FakeV3Engine engine(echoScript);
        const QSnmpV3User user = authUser();
        engine.addUser(user);
        engine.sendUnauthenticatedForgery = true;
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.integer(), std::optional<qint32>(42)); // not "FORGED"
        QVERIFY(session.transport().stats().droppedFiltered >= 1);
    }

    void msgMaxSizeIsNegotiated() {
        FakeV3Engine engine(echoScript);
        QSnmpV3User user;
        user.userName = QByteArrayLiteral("qsnmp-user");
        engine.addUser(user);
        engine.advertisedMaxSize = 484; // RFC floor
        QSnmpSession session(v3Config(engine, user));

        QVERIFY(waitFor(session.get({sysDescr0})).has_value()); // small: fits

        QList<Oid> many;
        for (quint64 i = 0; i < 60; ++i)
            many.append(Oid{1, 3, 6, 1, 4, 1, 4242, 1, 2, 3, 4, 5, 6, 7, 8, 9, i});
        const auto r = waitFor(session.get(many)); // encodes way past 484
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Transport);
        QCOMPARE(r.error().transportError()->kind, TransportErrorKind::MessageTooLarge);
    }

    void walkRunsOverV3() {
        // The high-level verbs ride the same core: a v3 walk needs no
        // special casing.
        FakeV3Engine engine([](const Pdu & req) {
            Pdu out;
            if (req.varbinds.first().oid < Oid{1, 3, 6, 1, 9, 1})
                out.varbinds = {VarBind{Oid{1, 3, 6, 1, 9, 1}, Value::integer(1)}};
            else if (req.varbinds.first().oid < Oid{1, 3, 6, 1, 9, 2})
                out.varbinds = {VarBind{Oid{1, 3, 6, 1, 9, 2}, Value::integer(2)}};
            else
                out.varbinds = {VarBind{Oid{1, 3, 6, 1, 9, 2}, Value::endOfMibView()}};
            return out;
        });
        const QSnmpV3User user = authUser();
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.walk(Oid{1, 3, 6, 1, 9}, {.maxRepetitions = 1}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 2);
    }

    void authPrivEncryptedRoundTrip() {
        if (!crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        if (!crypto::aes128CfbStatus().available)
            QSKIP("AES-128-CFB unavailable in this OpenSSL");

        FakeV3Engine engine(echoScript);
        QSnmpV3User user = authUser();
        user.privProtocol = usm::PrivProtocol::Aes128;
        user.privPassword = QByteArrayLiteral("privpass123");
        user.securityLevel = SecurityLevel::AuthPriv;
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->first().value.integer(), std::optional<qint32>(42));
    }

    // ---- authoritative engine identity (RFC 3411 §5 / 3414 §2.2) ----

    void engineIdentityGeneratesAndPersists() {
        std::optional<QSnmpEngineIdentity::State> store; // in-memory "disk"
        const auto load = [&store] { return store; };
        const auto save = [&store](const QSnmpEngineIdentity::State & s) {
            store = s;
            return true;
        };

        auto first = QSnmpEngineIdentity::start(load, save, 4242);
        QVERIFY2(first.has_value(), qPrintable(first ? QString() : first.error()));
        const QByteArray id = first->engineId();
        // RFC 3411 §5: enterprise with the high bit set, format octet 5.
        QCOMPARE(id.size(), 13);
        QCOMPARE(quint8(id[0]) & 0x80, 0x80);
        QCOMPARE(qFromBigEndian<quint32>(id.constData()) & 0x7fffffff, quint32(4242));
        QCOMPARE(int(id[4]), 5);
        QCOMPARE(first->boots(), quint32(1));
        QVERIFY(first->engineTime() >= 0);

        // "Restart": same identity, boots increments.
        auto second = QSnmpEngineIdentity::start(load, save, 4242);
        QVERIFY(second.has_value());
        QCOMPARE(second->engineId(), id);
        QCOMPARE(second->boots(), quint32(2));

        // Window check: own clock is inside; stale boots is outside.
        QVERIFY(second->inTimeWindow(2, second->engineTime()));
        QVERIFY(!second->inTimeWindow(1, second->engineTime()));
        QVERIFY(!second->inTimeWindow(2, second->engineTime() + 151));
    }

    void engineIdentityFileBacked() {
        const QString path =
            QDir::temp().filePath(QStringLiteral("qsnmp-engine-test-%1").arg(QRandomGenerator::global()->generate()));
        const auto cleanup = qScopeGuard([&path] { QFile::remove(path); });

        auto first = QSnmpEngineIdentity::startWithFile(path);
        QVERIFY2(first.has_value(), qPrintable(first ? QString() : first.error()));
        QCOMPARE(first->boots(), quint32(1));

        auto second = QSnmpEngineIdentity::startWithFile(path);
        QVERIFY(second.has_value());
        QCOMPARE(second->engineId(), first->engineId());
        QCOMPARE(second->boots(), quint32(2));
    }

    void engineIdentityEphemeralMode() {
        auto a = QSnmpEngineIdentity::ephemeral();
        auto b = QSnmpEngineIdentity::ephemeral();
        QCOMPARE(a.boots(), quint32(1));
        QCOMPARE(a.engineId().size(), 13);
        QVERIFY(a.engineId() != b.engineId()); // fresh identity per instance
        QVERIFY(a.inTimeWindow(1, a.engineTime()));
    }

    void engineIdentityRefusesWithoutPersistence() {
        const auto load = [] { return std::optional<QSnmpEngineIdentity::State>{}; };
        const auto saveFails = [](const QSnmpEngineIdentity::State &) { return false; };
        const auto r = QSnmpEngineIdentity::start(load, saveFails);
        QVERIFY(!r.has_value()); // unsaved boots would break replay protection
    }

    void authPrivWithoutSupportFailsFast() {
        if (crypto::privacyCompiled)
            QSKIP("built WITH privacy; the unavailability path is not reachable");
        FakeV3Engine engine(echoScript);
        QSnmpV3User user = authUser();
        user.privProtocol = usm::PrivProtocol::Aes128;
        user.privPassword = QByteArrayLiteral("privpass123");
        user.securityLevel = SecurityLevel::AuthPriv;
        engine.addUser(user);
        QSnmpSession session(v3Config(engine, user));

        const auto r = waitFor(session.get({sysDescr0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Security);
        QCOMPARE(engine.received(), 0); // rejected before any datagram
    }
};

QTEST_GUILESS_MAIN(TestV3Flow)
#include "test_v3flow.moc"
