// Interop: qsnmp Agent (QSnmpAgent) driven by a live pysnmp manager
// (manager.py) — the pysnmp→agent matrix: get/getnext/getbulk/set/walk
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

        // Constraint-bearing objects for the V2-SET-2 residual validation
        // steps, under a SEPARATE arc (…99999.2) so the walk-count
        // assertions over …99999.1 stay untouched.
        const auto carc = [](const char * suffix) {
            const std::string dotted = std::string("1.3.6.1.4.1.99999.2") + suffix;
            auto parsed = Oid::fromString(dotted);
            Q_ASSERT(parsed);
            return *parsed;
        };
        using WH = QSnmpMibRegistry::WriteHandler;
        // .1.0 length-constrained string (<= 8 octets) [V2-SET-2 step 4],
        // with a working undo so the commitFailed rollback contract is
        // testable [V2-SET-5].
        m_constrainedString = QByteArrayLiteral("short");
        mib.insert(
            carc(".1.0"), [this] { return Value::octetString(m_constrainedString); },
            WH{Value::Type::OctetString,
               [](const Value & v) -> std::expected<void, ErrorStatus> {
                   if (v.octetString()->size() > 8)
                       return std::unexpected(ErrorStatus::WrongLength);
                   return {};
               },
               [this](const Value & v) {
                   m_previousString = m_constrainedString;
                   m_constrainedString = *v.octetString();
                   return true;
               },
               [this] {
                   m_constrainedString = m_previousString;
                   return true;
               }});
        // .2.0 range-constrained int (1..100) [V2-SET-2 step 6]
        mib.insert(
            carc(".2.0"), [this] { return Value::integer(m_constrainedInt); },
            WH{Value::Type::Integer,
               [](const Value & v) -> std::expected<void, ErrorStatus> {
                   if (*v.integer() < 1 || *v.integer() > 100)
                       return std::unexpected(ErrorStatus::WrongValue);
                   return {};
               },
               [this](const Value & v) {
                   m_constrainedInt = *v.integer();
                   return true;
               },
               {}});
        // .3.0 consistency-gated int (even values only) [V2-SET-2 step 10]
        mib.insert(
            carc(".3.0"), [this] { return Value::integer(m_evenInt); },
            WH{Value::Type::Integer,
               [](const Value & v) -> std::expected<void, ErrorStatus> {
                   if (*v.integer() % 2 != 0)
                       return std::unexpected(ErrorStatus::InconsistentValue);
                   return {};
               },
               [this](const Value & v) {
                   m_evenInt = *v.integer();
                   return true;
               },
               {}});
        // .4.0 commit always fails [V2-SET-5]
        mib.insert(
            carc(".4.0"), [] { return Value::integer(0); },
            WH{Value::Type::Integer, {}, [](const Value &) { return false; }, {}});
        // .5.0 commits, but undo fails [V2-SET-6]
        mib.insert(
            carc(".5.0"), [] { return Value::integer(0); },
            WH{Value::Type::Integer, {}, [](const Value &) { return true; }, [] { return false; }});
        // .6.0 reader that throws -> genErr [V2-GET-4]
        mib.insert(carc(".6.0"), QSnmpMibRegistry::SyncReader([]() -> Value { throw std::runtime_error("boom"); }));
        // .7.0 commits with NO undo fn — the undoFailed-misreport probe
        mib.insert(
            carc(".7.0"), [] { return Value::integer(0); },
            WH{Value::Type::Integer, {}, [](const Value &) { return true; }, {}});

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

    // --- V2-SET-2 residual validation steps via constraint objects ---
    static QByteArray c(const char * suffix) {
        return QByteArray("1.3.6.1.4.1.99999.2") + suffix;
    }
    void setWrongLength() { // step 4
        expect(manager(QStringLiteral("2c"), {"set", c(".1.0"), "s:much-too-long-for-8"}),
               {"ERROR status=8(wrongLength) index=1"});
    }
    void setWrongValue() { // step 6
        expect(manager(QStringLiteral("2c"), {"set", c(".2.0"), "i:999"}), {"ERROR status=10(wrongValue) index=1"});
    }
    void setInconsistentValue() { // step 10
        expect(manager(QStringLiteral("2c"), {"set", c(".3.0"), "i:7"}),
               {"ERROR status=12(inconsistentValue) index=1"});
    }
    void setCommitFailed() { // V2-SET-5
        expect(manager(QStringLiteral("2c"), {"set", c(".4.0"), "i:1"}), {"ERROR status=14(commitFailed) index=1"});
    }
    void setCommitFailedUndoesEarlierBinding() { // V2-SET-5 as-if-simultaneous
        // First binding (constrained string, valid) would commit; second
        // fails -> whole Set fails and the first is rolled back.
        const CliResult r = manager(QStringLiteral("2c"), {"set", c(".1.0"), "s:rolled", c(".4.0"), "i:1"});
        expect(r, {"ERROR status=14(commitFailed) index=2"});
        expect(manager(QStringLiteral("2c"), {"get", c(".1.0")}), {"OctetString: short"}); // unchanged
    }
    void setMissingUndoReportsUndoFailed() { // V2-SET-6: absent undo fn
        // .7.0 commits (no undo available), .4.0 then fails commit. The
        // rollback is impossible -> RFC 3416 §4.2.5 demands undoFailed(15)
        // with error-index 0 (also the WriteHandler doc's contract) — and
        // mutated state is correct under undoFailed by definition.
        const CliResult r = manager(QStringLiteral("2c"), {"set", c(".7.0"), "i:1", c(".4.0"), "i:1"});
        QCOMPARE(r.exitCode, 0);
        expect(r, {"ERROR status=15(undoFailed) index=0"});
    }

    void setUndoFailed() { // V2-SET-6: error-index 0
        // .5.0 commits (undo broken), then .4.0 fails commit -> rollback of
        // .5.0 fails -> undoFailed with error-index 0.
        expect(manager(QStringLiteral("2c"), {"set", c(".5.0"), "i:1", c(".4.0"), "i:1"}),
               {"ERROR status=15(undoFailed) index=0"});
    }
    void setValidatedCommitWorks() { // happy path through a WriteHandler
        expect(manager(QStringLiteral("2c"), {"set", c(".2.0"), "i:42"}), {"Integer32: 42"});
        expect(manager(QStringLiteral("2c"), {"get", c(".2.0")}), {"Integer32: 42"});
    }

    // --- CX-7 mapping for the richer statuses, live on v1 ---
    void v1MapsWrongLengthToBadValue() {
        expect(manager(QStringLiteral("1"), {"set", c(".1.0"), "s:much-too-long-for-8"}),
               {"ERROR status=3(badValue) index=1"});
    }
    void v1MapsCommitFailedToGenErr() {
        expect(manager(QStringLiteral("1"), {"set", c(".4.0"), "i:1"}), {"ERROR status=5(genErr) index=1"});
    }

    // --- V2-GET-4: reader failure -> genErr with index ---
    void throwingReaderIsGenErr() {
        expect(manager(QStringLiteral("2c"), {"get", c(".6.0")}), {"ERROR status=5(genErr) index=1"});
        // and the agent survives to serve the next request
        expect(manager(QStringLiteral("2c"), {"get", a(".1.0")}), {"OctetString: qsnmp interop fixture"});
    }

    // --- V2-BULK-3: multi-repeater row-major interleave, live ---
    void getBulkMultiRepeaterInterleave() {
        const CliResult r = manager(QStringLiteral("2c"), {"getbulk", "0", "3", a(".1"), a(".4")});
        QCOMPARE(r.exitCode, 0);
        // iteration-major: (succ1 of R1, succ1 of R2), (succ2 of R1, ...)
        const QList<QByteArray> order{a(".1.0"), a(".4.0"), a(".2.0"), a(".5.0"), a(".3.0"), a(".6.0")};
        qsizetype pos = -1;
        for (const QByteArray & oidStr : order) {
            const qsizetype at = r.output.indexOf(oidStr + " = ");
            QVERIFY2(at > pos, qPrintable(QStringLiteral("%1 out of row-major order:\n%2")
                                              .arg(QString::fromUtf8(oidStr), QString::fromUtf8(r.output))));
            pos = at;
        }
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
    QByteArray m_constrainedString;
    QByteArray m_previousString;
    qint32 m_constrainedInt = 50;
    qint32 m_evenInt = 2;
};

QTEST_GUILESS_MAIN(TestInteropAgent)
#include "test_interop_agent.moc"
