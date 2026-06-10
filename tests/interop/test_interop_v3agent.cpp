// Interop: the REAL QSnmpAgent serving SNMPv3 (task #18) against a live
// pysnmp 7.1.27 v3 manager — the product-level counterpart of
// test_interop_v3.cpp's primitive-level evidence.
//
// Matrix: noAuthNoPriv, authNoPriv (MD5 + SHA1), authPriv (SHA1+AES128,
// MD5+DES when available), plus the security negatives: a wrong key is
// never accepted (and never times the agent out for others), an unknown
// user only ever gets a Report.
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <QEventLoop>
#include <QProcess>
#include <QTimer>

#include <qsnmp/agent.hpp>
#include <qsnmp/crypto.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;

namespace {

const QByteArray kAuthPassword = QByteArrayLiteral("maplesyrup-auth"); // shared with v3_manager.py
const QByteArray kPrivPassword = QByteArrayLiteral("maplesyrup-priv");

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

QSnmpV3AgentUser user(const char * name, usm::AuthProtocol auth, usm::PrivProtocol priv,
                      const QByteArray & authPassword = kAuthPassword) {
    QSnmpV3AgentUser u;
    u.userName = name;
    u.authProtocol = auth;
    u.authPassword = authPassword;
    u.privProtocol = priv;
    u.privPassword = kPrivPassword;
    return u;
}

struct ManagerRun {
    int exitCode = -1;
    QString out;
    QString err;
};

ManagerRun runManager(quint16 port, const QString & seclevel, const QString & userName) {
    QProcess proc;
    proc.start(qsnmp_interop::pythonExecutable(),
               {QStringLiteral("-u"), qsnmp_interop::scriptDir() + QStringLiteral("/v3_manager.py"),
                QString::number(port), userName, seclevel, QStringLiteral("1.3.6.1.2.1.1.1.0")});
    if (!proc.waitForStarted(10000))
        return {-1, {}, QStringLiteral("python process failed to start")};
    QEventLoop loop; // the agent serves on this same thread while pysnmp runs
    QObject::connect(&proc, &QProcess::finished, &loop, &QEventLoop::quit);
    QTimer::singleShot(30000, &loop, &QEventLoop::quit);
    loop.exec();
    if (proc.state() != QProcess::NotRunning) {
        proc.kill();
        proc.waitForFinished(5000);
        return {-1, QString::fromUtf8(proc.readAllStandardOutput()),
                QStringLiteral("timeout; stderr: ") + QString::fromUtf8(proc.readAllStandardError())};
    }
    return {proc.exitCode(), QString::fromUtf8(proc.readAllStandardOutput()),
            QString::fromUtf8(proc.readAllStandardError())};
}

} // namespace

class TestInteropV3Agent : public QObject {
    Q_OBJECT

private:
    std::unique_ptr<QSnmpAgent> m_agent;

    QString diag(const ManagerRun & run) const {
        return QStringLiteral("exit=%1 out=[%2] err=[%3]").arg(run.exitCode).arg(run.out.trimmed(), run.err.trimmed());
    }

    void positive(const QString & seclevel, const QString & userName) {
        const ManagerRun run = runManager(m_agent->localPort(), seclevel, userName);
        QVERIFY2(run.exitCode == 0, qPrintable(diag(run)));
        QVERIFY2(run.out.contains(QStringLiteral("VALUE qsnmp-v3-agent")), qPrintable(diag(run)));
    }

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");

        QSnmpAgentConfig config;
        config.address = QHostAddress::LocalHost;
        config.port = 0;
        config.v3Users = {
            user("u-none", usm::AuthProtocol::None, usm::PrivProtocol::None),
            user("u-md5", usm::AuthProtocol::Md5, usm::PrivProtocol::None),
            user("u-sha", usm::AuthProtocol::Sha1, usm::PrivProtocol::None),
            user("u-bad", usm::AuthProtocol::Sha1, usm::PrivProtocol::None,
                 QByteArrayLiteral("a-different-password")), // the wrong-key probe
        };
        if (crypto::privacyCompiled) {
            config.v3Users.append(user("u-aes", usm::AuthProtocol::Sha1, usm::PrivProtocol::Aes128));
            if (crypto::desCbcStatus())
                config.v3Users.append(user("u-des", usm::AuthProtocol::Md5, usm::PrivProtocol::Des));
        }
        m_agent = std::make_unique<QSnmpAgent>(std::move(config));
        m_agent->mib().insert(oid("1.3.6.1.2.1.1.1.0"), Value::octetString(QByteArrayLiteral("qsnmp-v3-agent")));
        const auto started = m_agent->start();
        QVERIFY2(started.has_value(), qPrintable(started ? QString() : started.error()));
    }

    void cleanupTestCase() {
        if (m_agent)
            m_agent->stop();
    }

    // ---- the positive matrix ----
    void noAuthNoPriv() {
        positive(QStringLiteral("noAuthNoPriv"), QStringLiteral("u-none"));
    }
    void authNoPrivMd5() {
        positive(QStringLiteral("authNoPriv-md5"), QStringLiteral("u-md5"));
    }
    void authNoPrivSha1() {
        positive(QStringLiteral("authNoPriv-sha"), QStringLiteral("u-sha"));
    }
    void authPrivSha1Aes128() {
        if (!crypto::aes128CfbStatus())
            QSKIP("AES-128-CFB unavailable (built without QSNMP_WITH_PRIVACY?)");
        positive(QStringLiteral("authPriv-sha-aes"), QStringLiteral("u-aes"));
    }
    void authPrivMd5Des() {
        if (!crypto::desCbcStatus())
            QSKIP("DES-CBC unavailable (OpenSSL legacy provider not loaded)");
        positive(QStringLiteral("authPriv-md5-des"), QStringLiteral("u-des"));
    }

    // ---- security negatives ----
    void wrongKeyNeverAccepted() {
        const quint32 before = m_agent->stats().usmStat(usm::UsmStat::WrongDigests);
        // pysnmp signs with the shared password; the agent's u-bad has a
        // different one — every authenticated packet must fail verification.
        const ManagerRun run =
            runManager(m_agent->localPort(), QStringLiteral("authNoPriv-sha"), QStringLiteral("u-bad"));
        QVERIFY2(run.exitCode != 0, qPrintable(diag(run)));
        QVERIFY2(!run.out.contains(QStringLiteral("VALUE")), qPrintable(diag(run)));
        QVERIFY2(m_agent->stats().usmStat(usm::UsmStat::WrongDigests) > before, qPrintable(diag(run)));
    }

    void unknownUserOnlyGetsReport() {
        const quint32 before = m_agent->stats().usmStat(usm::UsmStat::UnknownUserNames);
        const ManagerRun run =
            runManager(m_agent->localPort(), QStringLiteral("authNoPriv-sha"), QStringLiteral("ghost"));
        QVERIFY2(run.exitCode != 0, qPrintable(diag(run)));
        QVERIFY2(!run.out.contains(QStringLiteral("VALUE")), qPrintable(diag(run)));
        QVERIFY2(m_agent->stats().usmStat(usm::UsmStat::UnknownUserNames) > before, qPrintable(diag(run)));
    }

    // the agent survives all of the above and still serves
    void agentStillServes() {
        positive(QStringLiteral("authNoPriv-sha"), QStringLiteral("u-sha"));
    }
};

QTEST_GUILESS_MAIN(TestInteropV3Agent)
#include "test_interop_v3agent.moc"
