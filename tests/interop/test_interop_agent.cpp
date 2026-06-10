// Interop: qsnmp Agent (QSnmpAgent) driven by a live pysnmp manager
// (manager.py) — task #7 matrix slice (b): get/getnext/getbulk/set/walk
// over SNMPv1 and SNMPv2c against the in-process agent on an ephemeral
// loopback port.
//
// This is where the rows pysnmp's own agent cannot referee get their
// conformance truth (docs/compliance.md):
// - RAT-1 GET-miss classification (noSuchInstance vs noSuchObject)
// - V2-SET-2 validation: wrongType(7) / notWritable(17) — pysnmp's agent
//   coerces or mismaps these (Appendix A.1/A.2)
// - CX-2/3/4 agent side: Counter64 invisible to v1
// - CX-7 v2->v1 error-status mapping (notWritable->noSuchName,
//   wrongType->badValue)
// - RB-3: unknown community silently dropped + auth-failure hook
//
// The agent's test MIB mirrors responder.py's so both harness directions
// assert the same object set under 1.3.6.1.4.1.99999.1.
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <qsnmp/agent.hpp>

using namespace qsnmp;
using qsnmp_interop::CliResult;
using qsnmp_interop::runPython;

namespace {

constexpr auto kArc = "1.3.6.1.4.1.99999.1";

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

Oid arc(const char * suffix) {
    const std::string dotted = std::string(kArc) + suffix;
    return oid(dotted);
}

} // namespace

class TestInteropAgent : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");

        QSnmpAgentConfig config;
        config.address = QHostAddress::LocalHost;
        config.port = 0; // ephemeral
        config.readCommunities = {QByteArrayLiteral("public")};
        config.writeCommunities = {QByteArrayLiteral("public")};
        m_agent = std::make_unique<QSnmpAgent>(std::move(config));
        m_agent->setAuthenticationFailureHandler([this](const Endpoint &, const QByteArray &) { ++m_authFailures; });

        // Same object set as responder.py.
        auto & mib = m_agent->mib();
        mib.insert(arc(".1.0"), Value::octetString(QByteArrayLiteral("qsnmp interop fixture")));
        mib.insert(arc(".2.0"), Value::integer(-12345));
        mib.insertWritable(arc(".3.0"), Value::octetString(QByteArrayLiteral("initial")));
        mib.insert(arc(".4.0"), Value::counter32(4294967295U));
        mib.insert(arc(".5.0"), Value::gauge32(1000000));
        mib.insert(arc(".6.0"), Value::timeTicks(123456789));
        mib.insert(arc(".7.0"), Value::ipAddress(QHostAddress(QStringLiteral("192.0.2.1"))));
        mib.insert(arc(".8.0"), Value::counter64(18446744073709551615ULL));
        mib.insert(arc(".9.0"), Value::oid(arc(".1.0")));
        mib.insertWritable(arc(".10.0"), Value::integer(0));

        const auto started = m_agent->start();
        QVERIFY2(started.has_value(), qPrintable(started ? QString() : started.error()));
        QVERIFY(m_agent->localPort() != 0);
    }

    void cleanupTestCase() {
        if (m_agent)
            m_agent->stop();
    }

    void bothVersions_data() {
        QTest::addColumn<QString>("version");
        QTest::newRow("v1") << QStringLiteral("1");
        QTest::newRow("v2c") << QStringLiteral("2c");
    }

    // --- GET: all types via pysnmp manager [V2-GET-1 / V1-GET-5] ---
    void getAllTypes_data() {
        bothVersions_data();
    }
    void getAllTypes() {
        QFETCH(QString, version);
        const CliResult r =
            manager(version, {"get", a(".1.0"), a(".2.0"), a(".4.0"), a(".5.0"), a(".6.0"), a(".7.0"), a(".9.0")});
        QCOMPARE(r.exitCode, 0);
        expect(r,
               {"OctetString: qsnmp interop fixture", "Integer32: -12345", "Counter32: 4294967295", "Gauge32: 1000000",
                "TimeTicks: 123456789", "IpAddress: 192.0.2.1", "ObjectIdentifier: 1.3.6.1.4.1.99999.1.1.0"});
    }

    // --- GETNEXT ---
    void getNext_data() {
        bothVersions_data();
    }
    void getNext() {
        QFETCH(QString, version);
        const CliResult r = manager(version, {"getnext", a("")});
        QCOMPARE(r.exitCode, 0);
        expect(r, {QByteArray(kArc) + ".1.0 = OctetString: qsnmp interop fixture"});
    }

    // --- SET + read-back on writables [V2-SET-3 / V1-SET commit] ---
    void setAndGet_data() {
        bothVersions_data();
    }
    void setAndGet() {
        QFETCH(QString, version);
        const QByteArray text = "agent-set-v" + version.toLatin1();
        const CliResult w =
            manager(version, {"set", a(".3.0"), "s:" + text, a(".10.0"), version == "1" ? "i:111" : "i:222"});
        QCOMPARE(w.exitCode, 0);
        expect(w, {"OctetString: " + text});
        const CliResult r = manager(version, {"get", a(".3.0"), a(".10.0")});
        expect(r, {"OctetString: " + text, version == "1" ? "Integer32: 111" : "Integer32: 222"});
    }

    // --- SET validation, v2c: the rows pysnmp's agent gets wrong ---
    void setWrongTypeV2c() { // [V2-SET-2 step 3 -> wrongType(7)]
        const CliResult r = manager(QStringLiteral("2c"), {"set", a(".3.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status=7(wrongType) index=1"});
    }
    void setReadOnlyV2c() { // [V2-SET-2 step 9 -> notWritable(17)]
        const CliResult r = manager(QStringLiteral("2c"), {"set", a(".2.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status=17(notWritable) index=1"});
    }
    void setMissingV2c() { // [V2-SET-2 step 2 -> notWritable(17), no creation support]
        const CliResult r = manager(QStringLiteral("2c"), {"set", a(".99.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status="});
    }

    // --- SET validation, v1: CX-7 mapping (badValue / noSuchName) ---
    void setWrongTypeV1() { // wrongType -> badValue(3) [CX-7]
        const CliResult r = manager(QStringLiteral("1"), {"set", a(".3.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status=3(badValue) index=1"});
    }
    void setReadOnlyV1() { // notWritable -> noSuchName(2) [CX-7]
        const CliResult r = manager(QStringLiteral("1"), {"set", a(".2.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status=2(noSuchName) index=1"});
    }

    // --- RAT-1: GET-miss classification (v2c) ---
    void getMissClassification() {
        // request OID is a strict prefix of a registered instance
        expect(manager(QStringLiteral("2c"), {"get", a(".1")}), {"NoSuchInstance"});
        // a registered instance is a strict prefix of the request
        expect(manager(QStringLiteral("2c"), {"get", a(".1.0.5")}), {"NoSuchInstance"});
        // unrelated to any registered instance
        expect(manager(QStringLiteral("2c"), {"get", a(".99.0")}), {"NoSuchObject"});
        expect(manager(QStringLiteral("2c"), {"get", "1.3.6.1.4.1.55555.1.0"}), {"NoSuchObject"});
        // error-status stays noError for exception responses [V2-GET-2/3]
        const CliResult r = manager(QStringLiteral("2c"), {"get", a(".99.0")});
        QVERIFY(!r.output.contains("ERROR status="));
    }
    void getMissV1() { // all miss shapes -> noSuchName + index [V1-GET-1]
        for (const char * target : {".1", ".1.0.5", ".99.0"}) {
            const CliResult r = manager(QStringLiteral("1"), {"get", a(target)});
            QCOMPARE(r.exitCode, 0);
            expect(r, {"ERROR status=2(noSuchName) index=1"});
        }
    }

    // --- CX-2/3/4 agent side: Counter64 invisible to v1 ---
    void counter64V2c() {
        expect(manager(QStringLiteral("2c"), {"get", a(".8.0")}), {"Counter64: 18446744073709551615"});
    }
    void counter64V1Get() { // [CX-3]
        expect(manager(QStringLiteral("1"), {"get", a(".8.0")}), {"ERROR status=2(noSuchName) index=1"});
    }
    void walkV1SkipsCounter64() { // [CX-4]
        const CliResult r = manager(QStringLiteral("1"), {"walk", QByteArray(kArc)});
        QCOMPARE(r.exitCode, 0);
        QVERIFY2(!r.output.contains(a(".8.0")), "Counter64 leaked into v1 walk (RFC 3584 §4.2.2.1)");
        expect(r, {a(".7.0"), a(".9.0")}); // neighbors present, gap skipped
    }
    void walkV2cIncludesCounter64() {
        const CliResult r = manager(QStringLiteral("2c"), {"walk", QByteArray(kArc)});
        QCOMPARE(r.exitCode, 0);
        expect(r, {QByteArray(kArc) + ".8.0 = Counter64: 18446744073709551615"});
    }

    // --- GETBULK shape [V2-BULK-1/2/3] ---
    void getBulk() {
        const CliResult r = manager(QStringLiteral("2c"), {"getbulk", "1", "3", a(".1"), QByteArray(kArc)});
        QCOMPARE(r.exitCode, 0);
        // non-repeater: successor of .1 is .1.0; repeater: 3 successors of arc
        expect(r, {a(".1.0"), a(".2.0"), a(".3.0")});
    }
    void getBulkEndOfMib() { // walk runs into endOfMibView and terminates
        const CliResult r = manager(QStringLiteral("2c"), {"walk", a(".10")});
        QCOMPARE(r.exitCode, 0);
        expect(r, {a(".10.0")});
    }

    // --- RB-3: unknown community -> silent drop + auth-failure hook ---
    void wrongCommunityDropped() {
        const quint64 before = m_agent->stats().authenticationFailures;
        const int hookBefore = m_authFailures;
        const CliResult r = manager(QStringLiteral("2c"),
                                    {"--community", "wrong", "--timeout", "1", "--retries", "0", "get", a(".1.0")});
        QCOMPARE(r.exitCode, 2); // transport timeout, never an error response
        QCOMPARE(m_agent->stats().authenticationFailures, before + 1);
        QCOMPARE(m_authFailures, hookBefore + 1); // NT-6 suppressible hook fired
    }

private:
    static QByteArray a(const char * suffix) {
        return QByteArray(kArc) + suffix;
    }

    CliResult manager(const QString & version, const QList<QByteArray> & args) {
        QStringList cli{QStringLiteral("--port"), QString::number(m_agent->localPort()), QStringLiteral("--version"),
                        version};
        for (const QByteArray & arg : args)
            cli << QString::fromUtf8(arg);
        return runPython(QStringLiteral("manager.py"), cli);
    }

    void expect(const CliResult & r, const QList<QByteArray> & needles) {
        for (const QByteArray & needle : needles)
            QVERIFY2(r.output.contains(needle),
                     qPrintable(QStringLiteral("missing %1 in manager output:\n%2\nstderr: %3")
                                    .arg(QString::fromUtf8(needle), QString::fromUtf8(r.output),
                                         QString::fromUtf8(r.errors))));
    }

    std::unique_ptr<QSnmpAgent> m_agent;
    int m_authFailures = 0;
};

QTEST_GUILESS_MAIN(TestInteropAgent)
#include "test_interop_agent.moc"
