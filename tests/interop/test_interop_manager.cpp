// Interop: qsnmp Manager (QSnmpSession) against a live pysnmp 7.1.27
// CommandResponder agent (responder.py) — the manager→pysnmp matrix:
// get/getnext/getbulk/set/walk over SNMPv1 and SNMPv2c on a loopback
// ephemeral port.
//
// Reference behavior notes (docs/compliance.md):
// - CX-3/CX-4: pysnmp's agent hides Counter64 from v1 (noSuchName on Get,
//   skipped on walk) — asserted here as the RFC 3584 §4.2.2.1 reference.
// - Appendix A.1: pysnmp coerces type-mismatched SETs, so wrongType
//   assertions live in the qsnmp-agent-side tests, not here.
// - Appendix A.2: pysnmp answers GET-miss under a registered object with
//   noAccess(6)/genErr(5); only the fully-absent-subtree case yields a
//   clean noSuchObject exception, so that is what we assert on v2c.
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/session.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;
using qsnmp_interop::PysnmpResponder;
using QtCoroutine::waitFor;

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

Q_DECLARE_METATYPE(qsnmp::Version)

class TestInteropManager : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");
        m_responder = std::make_unique<PysnmpResponder>();
        QVERIFY2(m_responder->start(),
                 qPrintable(QStringLiteral("responder.py not ready: %1").arg(m_responder->stderrText())));
    }

    void bothVersions_data() {
        QTest::addColumn<Version>("version");
        QTest::newRow("v1") << Version::V1;
        QTest::newRow("v2c") << Version::V2c;
    }

    // --- GET: every scalar type round-trips through a real pysnmp agent ---
    void getAllTypes_data() {
        bothVersions_data();
    }
    void getAllTypes() {
        QFETCH(Version, version);
        auto session = makeSession(version);

        auto r = waitFor(
            session->get({arc(".1.0"), arc(".2.0"), arc(".4.0"), arc(".5.0"), arc(".6.0"), arc(".7.0"), arc(".9.0")}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 7);
        QCOMPARE((*r)[0].value.octetString(), QByteArrayLiteral("qsnmp interop fixture"));
        QCOMPARE((*r)[1].value.integer(), -12345);
        QCOMPARE((*r)[2].value.counter32(), 4294967295U);
        QCOMPARE((*r)[3].value.gauge32(), 1000000U);
        QCOMPARE((*r)[4].value.timeTicks(), 123456789U);
        QCOMPARE((*r)[5].value.ipAddress(), QHostAddress(QStringLiteral("192.0.2.1")));
        QCOMPARE((*r)[6].value.oid(), arc(".1.0"));
        // response varbind names echo the request [compliance V2-GET-1]
        QCOMPARE((*r)[0].oid, arc(".1.0"));
        QCOMPARE((*r)[6].oid, arc(".9.0"));
    }

    // --- GETNEXT ---
    void getNext_data() {
        bothVersions_data();
    }
    void getNext() {
        QFETCH(Version, version);
        auto session = makeSession(version);

        auto r = waitFor(session->getNext({arc("")}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 1);
        QCOMPARE((*r)[0].oid, arc(".1.0"));
        QCOMPARE((*r)[0].value.octetString(), QByteArrayLiteral("qsnmp interop fixture"));
    }

    // --- SET on writables, read back ---
    void setAndGet_data() {
        bothVersions_data();
    }
    void setAndGet() {
        QFETCH(Version, version);
        auto session = makeSession(version);
        const QByteArray text =
            version == Version::V1 ? QByteArrayLiteral("from-qsnmp-v1") : QByteArrayLiteral("from-qsnmp-v2c");
        const qint32 number = version == Version::V1 ? 1042 : 2042;

        auto w =
            waitFor(session->set({{arc(".3.0"), Value::octetString(text)}, {arc(".10.0"), Value::integer(number)}}));
        QVERIFY2(w.has_value(), qPrintable(w ? QString() : w.error().text()));
        QCOMPARE((*w)[0].value.octetString(), text);
        QCOMPARE((*w)[1].value.integer(), number);

        auto r = waitFor(session->get({arc(".3.0"), arc(".10.0")}));
        QVERIFY(r.has_value());
        QCOMPARE((*r)[0].value.octetString(), text);
        QCOMPARE((*r)[1].value.integer(), number);
    }

    // --- SET on a read-only object -> AgentError (status differs by stack,
    //     but must be an error-status response, never success) ---
    void setReadOnly_data() {
        bothVersions_data();
    }
    void setReadOnly() {
        QFETCH(Version, version);
        auto session = makeSession(version);

        auto r = waitFor(session->set({{arc(".2.0"), Value::integer(1)}}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QVERIFY(r.error().errorStatus() != ErrorStatus::NoError);
        QCOMPARE(r.error().errorIndex(), 1);
        QCOMPARE(r.error().errorOid(), arc(".2.0")); // [compliance CC-4]
    }

    // --- RFC 3584 §4.2.2.1: Counter64 visibility differs by version ---
    void counter64V2c() {
        auto session = makeSession(Version::V2c);
        auto r = waitFor(session->get({arc(".8.0")}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE((*r)[0].value.counter64(), 18446744073709551615ULL);
    }
    void counter64V1NoSuchName() { // [compliance CX-3]
        auto session = makeSession(Version::V1);
        auto r = waitFor(session->get({arc(".8.0")}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::NoSuchName);
        QCOMPARE(r.error().errorIndex(), 1);
    }

    // --- walk: v1 must skip the Counter64 instance, v2c must include it ---
    void walkV1SkipsCounter64() { // [compliance CX-4]
        auto session = makeSession(Version::V1);
        auto r = waitFor(session->walk(arc("")));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 9); // 10 instances minus the Counter64
        for (const VarBind & vb : *r)
            QVERIFY2(vb.value.type() != Value::Type::Counter64, "Counter64 leaked into a v1 walk (RFC 3584 §4.2.2.1)");
    }
    void walkV2cIncludesCounter64_data() {
        QTest::addColumn<bool>("useGetBulk");
        QTest::newRow("getbulk") << true;
        QTest::newRow("getnext") << false;
    }
    void walkV2cIncludesCounter64() {
        QFETCH(bool, useGetBulk);
        auto session = makeSession(Version::V2c);
        QSnmpWalkOptions options;
        options.useGetBulk = useGetBulk;
        auto r = waitFor(session->walk(arc(""), options));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 10);
        QCOMPARE((*r)[7].oid, arc(".8.0"));
        QCOMPARE((*r)[7].value.counter64(), 18446744073709551615ULL);
    }

    // --- GET miss: version-divergent (v1 error-status, v2c exception) ---
    void getMissingV1() { // [compliance CX-6 reference behavior]
        auto session = makeSession(Version::V1);
        auto r = waitFor(session->get({oid("1.3.6.1.4.1.55555.1.0")}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::AgentError);
        QCOMPARE(r.error().errorStatus(), ErrorStatus::NoSuchName);
    }
    void getMissingV2c() { // fully-absent subtree -> noSuchObject exception
        auto session = makeSession(Version::V2c);
        auto r = waitFor(session->get({oid("1.3.6.1.4.1.55555.1.0")}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE((*r)[0].value.type(), Value::Type::NoSuchObject);
        QCOMPARE((*r)[0].oid, oid("1.3.6.1.4.1.55555.1.0")); // name echoed
    }

    // --- GETBULK ---
    void getBulkV2c() {
        auto session = makeSession(Version::V2c);
        // non-repeaters=1: one successor of sysDescr; then 3 repetitions
        // into the test arc [compliance V2-BULK-1/2/3 shape, pysnmp side]
        auto r = waitFor(session->getBulk({oid("1.3.6.1.2.1.1.1"), arc("")}, 1, 3));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE(r->size(), 4); // 1 + 3
        QCOMPARE((*r)[0].oid, oid("1.3.6.1.2.1.1.1.0"));
        QCOMPARE((*r)[1].oid, arc(".1.0"));
        QCOMPARE((*r)[2].oid, arc(".2.0"));
        QCOMPARE((*r)[3].oid, arc(".3.0"));
    }
    void getBulkOnV1Rejected() { // [compliance CX-1: explicit API rejection]
        auto session = makeSession(Version::V1);
        auto r = waitFor(session->getBulk({arc("")}, 0, 4));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Mismatch);
    }

    // --- wrong community: agent drops silently, manager times out ---
    void wrongCommunityTimesOut() { // [compliance RB-3 manager experience]
        QSnmpSessionConfig config;
        config.target = {QHostAddress(m_responder->host()), m_responder->port()};
        config.version = Version::V2c;
        config.community = QByteArrayLiteral("wrong");
        config.retry = {300ms, 0};
        QSnmpSession session(std::move(config));
        auto r = waitFor(session.get({arc(".1.0")}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Transport);
        QVERIFY(r.error().isTimeout());
    }

private:
    std::unique_ptr<QSnmpSession> makeSession(Version version) {
        QSnmpSessionConfig config;
        config.target = {QHostAddress(m_responder->host()), m_responder->port()};
        config.version = version;
        config.community = QByteArrayLiteral("public");
        config.retry = {2000ms, 1};
        return std::make_unique<QSnmpSession>(std::move(config));
    }

    std::unique_ptr<PysnmpResponder> m_responder;
};

QTEST_GUILESS_MAIN(TestInteropManager)
#include "test_interop_manager.moc"
