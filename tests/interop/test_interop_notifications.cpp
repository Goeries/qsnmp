// Interop: notifications in BOTH directions — task #7 matrix slice (c).
//
// Direction A (qsnmp -> pysnmp): QSnmpAgent::sendTrap / sendInform to a
// live pysnmp notification receiver (notif_receiver.py). Covers NT-1/NT-2
// (sysUpTime.0 + snmpTrapOID.0 prepended), NT-7 (informs confirmed), and
// CX-10 (v2c->v1 trap translation per RFC 3584 §3.2 — verified through
// pysnmp's independent §3.1 back-translation, which must reconstruct the
// original trap OID).
//
// Direction B (pysnmp -> qsnmp): send_notif.py to a QSnmpTrapListener.
// Covers v1 trap reception + RFC 3584 §3.1 trap-OID synthesis (CX-9),
// v2c trap reception, and NT-3 (inform acknowledged — send_notif.py exits
// 0 only if the ack arrived; pysnmp hangs otherwise, Appendix A.4).
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/agent.hpp>
#include <qsnmp/session.hpp>

using namespace qsnmp;
using qsnmp_interop::CliResult;
using qsnmp_interop::NotifReceiver;
using qsnmp_interop::runPython;
using QtCoroutine::waitFor;

namespace {

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

} // namespace

class TestInteropNotifications : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");
    }

    // --- Direction A: qsnmp Agent -> pysnmp receiver --------------------- //

    void agentSendsV2cTrap() { // [NT-1]
        NotifReceiver receiver;
        QVERIFY2(receiver.start(), qPrintable(receiver.stderrText()));
        QSnmpAgent agent(agentConfig());

        const QSnmpTrapTarget target{
            {QHostAddress(receiver.host()), receiver.port()}, QByteArrayLiteral("public"), Version::V2c};
        const auto sent =
            agent.sendTrap(target, oid("1.3.6.1.4.1.99999.0.7"),
                           {{oid("1.3.6.1.4.1.99999.1.1.0"), Value::octetString(QByteArrayLiteral("qsnmp-trap"))}});
        QVERIFY2(sent.has_value(), qPrintable(sent ? QString() : sent.error().detail));

        const QByteArray line = receiver.nextLine();
        QVERIFY2(line.startsWith("NOTIF"), qPrintable(receiver.stderrText()));
        // sysUpTime.0 + snmpTrapOID.0 prepended, then the payload object
        QVERIFY(line.contains("trapoid=1.3.6.1.4.1.99999.0.7"));
        QVERIFY(line.contains("nvb=3"));
        QVERIFY(line.contains("1.3.6.1.4.1.99999.1.1.0=qsnmp-trap"));
    }

    void agentSendsV1TranslatedTrap() { // [CX-10 via pysnmp's §3.1 back-translation]
        NotifReceiver receiver;
        QVERIFY2(receiver.start(), qPrintable(receiver.stderrText()));
        QSnmpAgent agent(agentConfig());

        const QSnmpTrapTarget target{
            {QHostAddress(receiver.host()), receiver.port()}, QByteArrayLiteral("public"), Version::V1};
        const auto sent =
            agent.sendTrap(target, oid("1.3.6.1.4.1.99999.0.7"),
                           {{oid("1.3.6.1.4.1.99999.1.1.0"), Value::octetString(QByteArrayLiteral("qsnmp-v1-trap"))}});
        QVERIFY2(sent.has_value(), qPrintable(sent ? QString() : sent.error().detail));

        const QByteArray line = receiver.nextLine();
        QVERIFY2(line.startsWith("NOTIF"), qPrintable(receiver.stderrText()));
        // pysnmp reconstructs the trap OID from enterprise/specific-trap:
        // round-trip §3.2 (qsnmp) -> wire v1 -> §3.1 (pysnmp) must be lossless
        QVERIFY2(line.contains("trapoid=1.3.6.1.4.1.99999.0.7"), line.constData());
        QVERIFY(line.contains("1.3.6.1.4.1.99999.1.1.0=qsnmp-v1-trap"));
    }

    void agentV1TrapWithCounter64Rejected() { // [CX-10: unrepresentable -> error, never sent]
        QSnmpAgent agent(agentConfig());
        const QSnmpTrapTarget target{{QHostAddress::LocalHost, 1}, QByteArrayLiteral("public"), Version::V1};
        const auto sent = agent.sendTrap(target, oid("1.3.6.1.4.1.99999.0.7"),
                                         {{oid("1.3.6.1.4.1.99999.1.8.0"), Value::counter64(1)}});
        QVERIFY(!sent.has_value());
        QCOMPARE(sent.error().kind, QSnmpNotifyError::Kind::InvalidArgument);
    }

    void agentSendsInform() { // [NT-2, NT-7: confirmed delivery]
        NotifReceiver receiver;
        QVERIFY2(receiver.start(), qPrintable(receiver.stderrText()));
        QSnmpAgent agent(agentConfig());

        const QSnmpTrapTarget target{
            {QHostAddress(receiver.host()), receiver.port()}, QByteArrayLiteral("public"), Version::V2c};
        auto result = waitFor(agent.sendInform(
            target, oid("1.3.6.1.4.1.99999.0.8"),
            {{oid("1.3.6.1.4.1.99999.1.1.0"), Value::octetString(QByteArrayLiteral("qsnmp-inform"))}}));
        QVERIFY2(result.has_value(), qPrintable(result ? QString() : result.error().detail));

        const QByteArray line = receiver.nextLine();
        QVERIFY(line.contains("trapoid=1.3.6.1.4.1.99999.0.8"));
        QVERIFY(line.contains("1.3.6.1.4.1.99999.1.1.0=qsnmp-inform"));
        QCOMPARE(agent.stats().informsSent, quint64(1));
    }

    void agentInformTimeoutSurfaces() { // no receiver -> Kind::Transport
        QSnmpAgent agent(agentConfig());
        QSnmpTrapTarget target{{QHostAddress::LocalHost, 1}, QByteArrayLiteral("public"), Version::V2c};
        QSnmpRetryPolicy policy{std::chrono::milliseconds(200), 0};
        auto result = waitFor(agent.sendInform(target, oid("1.3.6.1.4.1.99999.0.8"), {}, policy));
        QVERIFY(!result.has_value());
        QCOMPARE(result.error().kind, QSnmpNotifyError::Kind::Transport);
    }

    // --- Direction B: pysnmp -> QSnmpTrapListener ------------------------ //

    void listenerReceivesV2cTrap() {
        QSnmpTrapListener listener;
        QVERIFY(listener.start(QHostAddress::LocalHost, 0).has_value());

        auto pending = listener.next();
        const CliResult sender = sendNotif(listener.localPort(), "trap", "2c");
        QCOMPARE(sender.exitCode, 0);

        auto notification = waitFor(std::move(pending));
        QVERIFY(notification.has_value());
        QCOMPARE(notification->version, Version::V2c);
        QVERIFY(!notification->isInform);
        QCOMPARE(notification->trapOid, oid("1.3.6.1.4.1.99999.0.1"));
        QCOMPARE(notification->sysUpTime, quint32(123456));
        QCOMPARE(notification->community, QByteArrayLiteral("public"));
    }

    void listenerAcksInform() { // [NT-3: RFC 3416 §4.2.7]
        QSnmpTrapListener listener;
        QVERIFY(listener.start(QHostAddress::LocalHost, 0).has_value());

        auto pending = listener.next();
        // send_notif.py exits 0 ONLY if the acknowledgment Response arrived
        const CliResult sender = sendNotif(listener.localPort(), "inform", "2c");
        QCOMPARE(sender.exitCode, 0);

        auto notification = waitFor(std::move(pending));
        QVERIFY(notification.has_value());
        QVERIFY(notification->isInform);
        QCOMPARE(notification->trapOid, oid("1.3.6.1.4.1.99999.0.1"));
        QCOMPARE(listener.informsAcked(), quint64(1));
    }

    void listenerReceivesV1Trap() { // [CX-9: §3.1 synthesis on reception]
        QSnmpTrapListener listener;
        QVERIFY(listener.start(QHostAddress::LocalHost, 0).has_value());

        auto pending = listener.next();
        const CliResult sender = sendNotif(listener.localPort(), "trap", "1");
        QCOMPARE(sender.exitCode, 0);

        auto notification = waitFor(std::move(pending));
        QVERIFY(notification.has_value());
        QCOMPARE(notification->version, Version::V1);
        QVERIFY(notification->v1.has_value());
        // pysnmp sent enterprise=1.3.6.1.4.1.99999, enterpriseSpecific(6),
        // specific-trap 1; the listener synthesizes enterprise.0.specific
        QCOMPARE(notification->v1->enterprise, oid("1.3.6.1.4.1.99999"));
        QCOMPARE(notification->v1->genericTrap, GenericTrap::EnterpriseSpecific);
        QCOMPARE(notification->v1->specificTrap, 1);
        QCOMPARE(notification->trapOid, oid("1.3.6.1.4.1.99999.0.1")); // [CX-9]
        QCOMPARE(notification->sysUpTime, quint32(123456));
    }

private:
    static QSnmpAgentConfig agentConfig() {
        QSnmpAgentConfig config;
        config.address = QHostAddress::LocalHost;
        config.port = 0;
        config.notifyBindAddress = QHostAddress::LocalHost;
        return config;
    }

    static CliResult sendNotif(quint16 port, const char * type, const char * version) {
        return runPython(QStringLiteral("send_notif.py"),
                         {QStringLiteral("--port"), QString::number(port), QStringLiteral("--type"),
                          QString::fromLatin1(type), QStringLiteral("--version"), QString::fromLatin1(version)});
    }
};

QTEST_GUILESS_MAIN(TestInteropNotifications)
#include "test_interop_notifications.moc"
