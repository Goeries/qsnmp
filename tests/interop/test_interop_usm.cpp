// Interop: product-level SNMPv3/USM matrix — task #7 slice (d).
//
// QSnmpSession (QSnmpV3User config; discovery, timeliness sync, msgID
// correlation, sign/verify and encrypt/decrypt all transparent) against a
// live pysnmp 7.1.27 v3 agent (responder_v3.py) on an ephemeral loopback
// port: noAuthNoPriv / authNoPriv(MD5, SHA1, SHA256) / authPriv(MD5+DES,
// SHA1+DES, SHA1+AES128, SHA256+AES128).
//
// Security-critical negatives: wrong auth password must NEVER produce a
// false accept (manager's #12 evidence reproduced and extended here);
// wrong priv password must never yield plaintext; unknown user surfaces
// usmStatsUnknownUserNames as a typed Security error [USM-2, V3-MSG-8].
//
// The agent->pysnmp direction lands with task #18 (agent-side v3 serving).
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/session.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;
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

struct Cell {
    const char * user;
    usm::AuthProtocol auth;
    usm::PrivProtocol priv;
    SecurityLevel level;
};

} // namespace

Q_DECLARE_METATYPE(Cell)

class TestInteropUsm : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");
        m_responder = std::make_unique<qsnmp_interop::PysnmpResponder>();
        m_responder->setScript(QStringLiteral("responder_v3.py"));
        QVERIFY2(m_responder->start(), qPrintable(m_responder->stderrText()));
    }

    void matrix_data() {
        QTest::addColumn<Cell>("cell");
        using A = usm::AuthProtocol;
        using P = usm::PrivProtocol;
        QTest::newRow("noAuthNoPriv") << Cell{"usr-none", A::None, P::None, SecurityLevel::NoAuthNoPriv};
        QTest::newRow("authNoPriv-md5") << Cell{"usr-md5", A::Md5, P::None, SecurityLevel::AuthNoPriv};
        QTest::newRow("authNoPriv-sha1") << Cell{"usr-sha", A::Sha1, P::None, SecurityLevel::AuthNoPriv};
        QTest::newRow("authNoPriv-sha256") << Cell{"usr-sha256", A::Sha256, P::None, SecurityLevel::AuthNoPriv};
        QTest::newRow("authPriv-md5-des") << Cell{"usr-md5-des", A::Md5, P::Des, SecurityLevel::AuthPriv};
        QTest::newRow("authPriv-sha1-des") << Cell{"usr-sha-des", A::Sha1, P::Des, SecurityLevel::AuthPriv};
        QTest::newRow("authPriv-sha1-aes") << Cell{"usr-sha-aes", A::Sha1, P::Aes128, SecurityLevel::AuthPriv};
        QTest::newRow("authPriv-sha256-aes") << Cell{"usr-sha256-aes", A::Sha256, P::Aes128, SecurityLevel::AuthPriv};
    }

    // --- full command round trip per cell (discovery + sync transparent) ---
    void matrix() {
        QFETCH(Cell, cell);
        if (cell.priv != usm::PrivProtocol::None && !crypto::privacyCompiled)
            QSKIP("qsnmp built without QSNMP_WITH_PRIVACY");

        auto session = makeSession(cell);
        auto r = waitFor(session->get({arc(".1.0"), arc(".8.0")}));
        QVERIFY2(r.has_value(), qPrintable(r ? QString() : r.error().text()));
        QCOMPARE((*r)[0].value.octetString(), QByteArrayLiteral("qsnmp interop fixture"));
        QCOMPARE((*r)[1].value.counter64(), 18446744073709551615ULL); // v3 carries Counter64

        auto w = waitFor(session->walk(arc("")));
        QVERIFY2(w.has_value(), qPrintable(w ? QString() : w.error().text()));
        QCOMPARE(w->size(), 10); // all instances incl. Counter64 (no v1 hiding)

        // SET round trip exercises sign/encrypt on the request AND the
        // response in both directions.
        const QByteArray text = QByteArrayLiteral("v3-") + cell.user;
        auto s = waitFor(session->set({{arc(".3.0"), Value::octetString(text)}}));
        QVERIFY2(s.has_value(), qPrintable(s ? QString() : s.error().text()));
        QCOMPARE((*s)[0].value.octetString(), text);
    }

    // --- SECURITY: wrong auth password must never falsely accept ---
    void wrongAuthPasswordNeverAccepts_data() {
        QTest::addColumn<Cell>("cell");
        using A = usm::AuthProtocol;
        using P = usm::PrivProtocol;
        QTest::newRow("md5") << Cell{"usr-md5", A::Md5, P::None, SecurityLevel::AuthNoPriv};
        QTest::newRow("sha1") << Cell{"usr-sha", A::Sha1, P::None, SecurityLevel::AuthNoPriv};
        QTest::newRow("sha256") << Cell{"usr-sha256", A::Sha256, P::None, SecurityLevel::AuthNoPriv};
    }
    void wrongAuthPasswordNeverAccepts() {
        QFETCH(Cell, cell);
        auto session = makeSession(cell, QByteArrayLiteral("wrong-password"));
        auto r = waitFor(session->get({arc(".1.0")}));
        QVERIFY2(!r.has_value(), "FALSE ACCEPT: wrong auth password yielded data");
        // pysnmp drops bad-MAC requests (usmStatsWrongDigests Report only
        // when reportable + identity known); accept timeout or typed
        // Security — anything but success.
        QVERIFY(r.error().kind() == QSnmpError::Kind::Transport || r.error().kind() == QSnmpError::Kind::Security);
    }

    void wrongPrivPasswordNeverDecrypts() {
        if (!crypto::privacyCompiled)
            QSKIP("qsnmp built without QSNMP_WITH_PRIVACY");
        Cell cell{"usr-sha-aes", usm::AuthProtocol::Sha1, usm::PrivProtocol::Aes128, SecurityLevel::AuthPriv};
        auto session = makeSession(cell, QByteArray(), QByteArrayLiteral("wrong-password"));
        auto r = waitFor(session->get({arc(".1.0")}));
        QVERIFY2(!r.has_value(), "wrong priv password yielded data");
    }

    void unknownUserIsTypedSecurityError() { // [USM-2 step 3, V3-MSG-8]
        Cell cell{"usr-ghost", usm::AuthProtocol::Sha1, usm::PrivProtocol::None, SecurityLevel::AuthNoPriv};
        auto session = makeSession(cell);
        auto r = waitFor(session->get({arc(".1.0")}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), QSnmpError::Kind::Security);
        QVERIFY(r.error().usmStat().has_value());
        QCOMPARE(*r.error().usmStat(), usm::UsmStat::UnknownUserNames);
    }

    void securityLevelBelowUserMinimumRejected() { // [USM-2 step 4]
        // usr-sha-aes is configured authPriv on the agent; asking
        // noAuthNoPriv must fail (unsupportedSecLevels or drop), never data.
        Cell cell{"usr-sha-aes", usm::AuthProtocol::None, usm::PrivProtocol::None, SecurityLevel::NoAuthNoPriv};
        auto session = makeSession(cell);
        auto r = waitFor(session->get({arc(".1.0")}));
        QVERIFY2(!r.has_value(), "below-minimum security level yielded data");
    }

private:
    std::unique_ptr<QSnmpSession> makeSession(const Cell & cell, QByteArray authOverride = {},
                                              QByteArray privOverride = {}) {
        QSnmpSessionConfig config;
        config.target = {QHostAddress(m_responder->host()), m_responder->port()};
        config.version = Version::V3;
        QSnmpV3User user;
        user.userName = cell.user;
        user.authProtocol = cell.auth;
        user.authPassword = authOverride.isEmpty() ? QByteArrayLiteral("authpass-1") : authOverride;
        user.privProtocol = cell.priv;
        user.privPassword = privOverride.isEmpty() ? QByteArrayLiteral("privpass-1") : privOverride;
        user.securityLevel = cell.level;
        config.v3User = user;
        config.retry = {2000ms, 1};
        return std::make_unique<QSnmpSession>(std::move(config));
    }

    std::unique_ptr<qsnmp_interop::PysnmpResponder> m_responder;
};

QTEST_GUILESS_MAIN(TestInteropUsm)
#include "test_interop_usm.moc"
