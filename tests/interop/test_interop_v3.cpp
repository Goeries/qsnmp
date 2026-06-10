// Interop: SNMPv3/USM primitives (task #13 — the evidence half of #6's
// acceptance bar) against a live pysnmp 7.1.27 v3 manager.
//
// A fake AUTHORITATIVE engine is assembled here from codec's pure primitives
// only (V3Message, usm::verify/encodeSigned/encrypt/decrypt, the usmStats
// Report mapping) — deliberately NOT the product agent: this pins the
// primitive layer; qa's #7 matrix covers the product once #12 lands.
//
// Each test drives v3_manager.py (pysnmp does its own full USM processing):
//   discovery probe        -> our usmStatsUnknownEngineIDs Report
//   time-sync / GET        -> we VERIFY their HMAC (and DECRYPT under priv),
//                             answer out-of-window requests with a SIGNED
//                             usmStatsNotInTimeWindows Report,
//                             then serve a signed (+encrypted) Response
//   pysnmp accepts         -> proves an independent stack validates OUR
//                             MAC/ciphertext, and we validated THEIRS.
#include "fixture.hpp"

#include <QtTest/QtTest>

#include <QEventLoop>
#include <QNetworkDatagram>
#include <QProcess>
#include <QTimer>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/crypto.hpp>
#include <qsnmp/transport.hpp>
#include <qsnmp/usm.hpp>
#include <qsnmp/v3message.hpp>

using namespace std::chrono_literals;
using namespace qsnmp;
using QtCoroutine::QTask;

namespace {

const QByteArray kAuthPassword = QByteArrayLiteral("maplesyrup-auth"); // shared with v3_manager.py
const QByteArray kPrivPassword = QByteArrayLiteral("maplesyrup-priv");
const QByteArray kAnswer = QByteArrayLiteral("qsnmp-v3-interop");

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

// A minimal authoritative engine: fixed engineID/boots/time, one user, one
// MIB instance, RFC 3414 §4 discovery + time synchronization, then serving.
class FakeAuthoritativeEngine {
public:
    struct Stats {
        int discoveryReports = 0;  // usmStatsUnknownEngineIDs sent
        int timeSyncReports = 0;   // usmStatsNotInTimeWindows sent
        int macsVerified = 0;      // inbound HMACs that checked out
        int macFailures = 0;       // inbound HMACs that did NOT (must stay 0)
        int decryptedRequests = 0; // inbound encryptedPDUs opened
        int servedResponses = 0;
        QStringList errors; // anything unexpected, for diagnostics
    };

    FakeAuthoritativeEngine(usm::AuthProtocol auth, usm::PrivProtocol priv)
        : m_auth(auth),
          m_priv(priv),
          m_engineId(QByteArray::fromHex("80001f8805") + QByteArrayLiteral("qsnmpv3")) {
        if (m_auth != usm::AuthProtocol::None) {
            m_authKey = usm::localizedKeyFromPassword(kAuthPassword, m_engineId, m_auth);
            if (m_priv != usm::PrivProtocol::None)
                m_privKey = usm::localizedKeyFromPassword(kPrivPassword, m_engineId, m_auth);
        }
    }

    ~FakeAuthoritativeEngine() {
        m_stop.request_stop();
    }

    bool start() {
        if (!m_listener.bind(QHostAddress::LocalHost))
            return false;
        m_serveTask.emplace(serve(m_stop.get_token()));
        return true;
    }

    [[nodiscard]] quint16 port() const {
        return m_listener.localPort();
    }
    [[nodiscard]] const Stats & stats() const {
        return m_stats;
    }

private:
    QTask<void> serve(std::stop_token st) {
        for (;;) {
            auto datagram = co_await m_listener.next(st);
            if (!datagram)
                co_return;
            handle(datagram->data(), {datagram->senderAddress(), static_cast<quint16>(datagram->senderPort())});
        }
    }

    void handle(const QByteArray & data, const Endpoint & peer) {
        auto decoded = V3Message::decode(data);
        if (!decoded) {
            m_stats.errors << QStringLiteral("decode: %1").arg(decoded.error().text());
            return;
        }
        V3Message & msg = *decoded;

        // RFC 3414 §4: discovery — empty authoritative engine ID.
        if (msg.usm.engineId.isEmpty()) {
            ++m_stats.discoveryReports;
            sendReport(msg, usm::UsmStat::UnknownEngineIds, m_stats.discoveryReports,
                       /*sign=*/false, peer);
            return;
        }
        if (msg.usm.engineId != m_engineId) {
            m_stats.errors
                << QStringLiteral("request for foreign engine %1").arg(QString::fromLatin1(msg.usm.engineId.toHex()));
            return;
        }

        // Authenticated path: verify their MAC before anything else (§3.2).
        if (m_auth != usm::AuthProtocol::None) {
            if (msg.securityLevel == SecurityLevel::NoAuthNoPriv) {
                m_stats.errors << QStringLiteral("unauthenticated request to an auth user");
                return;
            }
            if (auto verified = usm::verify(data, m_authKey, m_auth); !verified) {
                ++m_stats.macFailures;
                m_stats.errors << QStringLiteral("verify: %1").arg(verified.error().text());
                return;
            }
            ++m_stats.macsVerified;
        }

        // Privacy: open the encryptedPDU with their salt/boots/time.
        if (msg.isEncrypted()) {
            if (auto opened = usm::decryptInMessage(msg, m_privKey, m_priv); !opened) {
                m_stats.errors << QStringLiteral("decrypt: %1").arg(opened.error().text());
                return;
            }
            ++m_stats.decryptedRequests;
        }

        // Time synchronization (§3.2 step 7): out-of-window authenticated
        // requests earn a SIGNED notInTimeWindows Report with our clock.
        const auto inWindow = [](qint32 boots, qint32 time) {
            return boots == kBoots && (time >= kTime ? time - kTime : kTime - time) <= 150;
        };
        if (m_auth != usm::AuthProtocol::None && !inWindow(msg.usm.engineBoots, msg.usm.engineTime)) {
            ++m_stats.timeSyncReports;
            sendReport(msg, usm::UsmStat::NotInTimeWindows, m_stats.timeSyncReports,
                       /*sign=*/true, peer);
            return;
        }

        serveGet(msg, peer);
    }

    // Report-PDU answering `request` (RFC 3412 §7.2.6: msgID echoed so the
    // sender can correlate; request-id echoed when we could read the PDU).
    void sendReport(const V3Message & request, usm::UsmStat stat, int counter, bool sign, const Endpoint & peer) {
        Pdu report;
        report.type = PduType::Report;
        if (const auto requestId = request.requestId())
            report.requestId = *requestId;
        report.varbinds.append(VarBind{usm::usmStatsOid(stat), Value::counter32(static_cast<quint32>(counter))});

        V3Message reply;
        reply.msgId = request.msgId;
        reply.msgMaxSize = 65507;
        reply.reportable = false;
        reply.securityLevel = sign ? SecurityLevel::AuthNoPriv : SecurityLevel::NoAuthNoPriv;
        reply.usm.engineId = m_engineId;
        reply.usm.engineBoots = kBoots;
        reply.usm.engineTime = kTime;
        reply.usm.userName = sign ? request.usm.userName : QByteArray();
        reply.scopedPduData = ScopedPdu{m_engineId, QByteArray(), std::move(report)};

        const auto encoded = sign ? usm::encodeSigned(std::move(reply), m_authKey, m_auth) : reply.encode();
        if (!encoded) {
            m_stats.errors << QStringLiteral("report encode: %1").arg(encoded.error().text());
            return;
        }
        m_listener.send(*encoded, peer);
    }

    void serveGet(const V3Message & request, const Endpoint & peer) {
        const ScopedPdu * scoped = request.scopedPdu();
        if (scoped == nullptr || scoped->pdu.type != PduType::GetRequest) {
            m_stats.errors << QStringLiteral("expected a plaintext GetRequest at this point");
            return;
        }

        Pdu response;
        response.type = PduType::Response;
        response.requestId = scoped->pdu.requestId;
        for (const VarBind & vb : scoped->pdu.varbinds)
            response.varbinds.append(VarBind{vb.oid, Value::octetString(kAnswer)});

        V3Message reply;
        reply.msgId = request.msgId;
        reply.msgMaxSize = 65507;
        reply.reportable = false;
        reply.securityLevel = request.securityLevel;
        reply.usm.engineId = m_engineId;
        reply.usm.engineBoots = kBoots;
        reply.usm.engineTime = kTime;
        reply.usm.userName = request.usm.userName;
        reply.scopedPduData = ScopedPdu{scoped->contextEngineId.isEmpty() ? m_engineId : scoped->contextEngineId,
                                        scoped->contextName, std::move(response)};

        std::expected<QByteArray, Error> encoded;
        if (request.securityLevel == SecurityLevel::AuthPriv) {
            // salt is taken by reference and incremented by the codec on
            // each successful encryption — no caller-side ++ (reuse-safety
            // lives in one place).
            if (auto sealed = usm::encryptInMessage(reply, m_privKey, m_priv, m_salt); !sealed) {
                m_stats.errors << QStringLiteral("encrypt: %1").arg(sealed.error().text());
                return;
            }
            encoded = usm::encodeSigned(std::move(reply), m_authKey, m_auth);
        } else if (request.securityLevel == SecurityLevel::AuthNoPriv) {
            encoded = usm::encodeSigned(std::move(reply), m_authKey, m_auth);
        } else {
            encoded = reply.encode();
        }
        if (!encoded) {
            m_stats.errors << QStringLiteral("response encode: %1").arg(encoded.error().text());
            return;
        }
        m_listener.send(*encoded, peer);
        ++m_stats.servedResponses;
    }

    static constexpr qint32 kBoots = 7;
    static constexpr qint32 kTime = 42000;

    usm::AuthProtocol m_auth;
    usm::PrivProtocol m_priv;
    QByteArray m_engineId;
    QByteArray m_authKey;
    QByteArray m_privKey;
    quint64 m_salt = 0x71534e4d50333133ULL; // arbitrary start; codec increments per use
    QSnmpDatagramListener m_listener;
    Stats m_stats;
    std::stop_source m_stop;
    std::optional<QTask<void>> m_serveTask; // last member: destroyed first
};

struct ManagerRun {
    int exitCode = -1;
    QString out;
    QString err;
};

ManagerRun runManager(quint16 port, const QString & seclevel, const QString & user = QStringLiteral("interop-user")) {
    QProcess proc;
    proc.start(qsnmp_interop::pythonExecutable(),
               {QStringLiteral("-u"), qsnmp_interop::scriptDir() + QStringLiteral("/v3_manager.py"),
                QString::number(port), user, seclevel, QStringLiteral("1.3.6.1.2.1.1.1.0")});
    if (!proc.waitForStarted(10000))
        return {-1, {}, QStringLiteral("python process failed to start")};
    // Spin the event loop while pysnmp runs: the fake engine's serve
    // coroutine must keep handling datagrams on this same thread.
    QEventLoop loop;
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

class TestInteropV3 : public QObject {
    Q_OBJECT

private:
    void exchange(usm::AuthProtocol auth, usm::PrivProtocol priv, const QString & seclevel) {
        FakeAuthoritativeEngine engine(auth, priv);
        QVERIFY(engine.start());
        const ManagerRun run = runManager(engine.port(), seclevel);
        const auto & stats = engine.stats();
        const QString diagnostics =
            QStringLiteral("exit=%1 out=[%2] err=[%3] engineErrors=[%4]")
                .arg(run.exitCode)
                .arg(run.out.trimmed(), run.err.trimmed(), stats.errors.join(QStringLiteral("; ")));

        QVERIFY2(stats.macFailures == 0, qPrintable(diagnostics));
        QVERIFY2(run.exitCode == 0, qPrintable(diagnostics));
        // pysnmp ACCEPTED our (signed/encrypted) Response and printed the value
        QVERIFY2(run.out.contains(QStringLiteral("VALUE qsnmp-v3-interop")), qPrintable(diagnostics));
        QVERIFY2(stats.discoveryReports >= 1, qPrintable(diagnostics)); // RFC 3414 §4 ran
        QVERIFY2(stats.servedResponses >= 1, qPrintable(diagnostics));
        if (auth != usm::AuthProtocol::None)
            QVERIFY2(stats.macsVerified >= 1, qPrintable(diagnostics)); // we verified THEIR HMAC
        if (priv != usm::PrivProtocol::None)
            QVERIFY2(stats.decryptedRequests >= 1, qPrintable(diagnostics)); // we opened THEIR ciphertext
    }

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");
    }

    void noAuthNoPriv() {
        exchange(usm::AuthProtocol::None, usm::PrivProtocol::None, QStringLiteral("noAuthNoPriv"));
    }

    void authNoPrivMd5() {
        exchange(usm::AuthProtocol::Md5, usm::PrivProtocol::None, QStringLiteral("authNoPriv-md5"));
    }

    void authNoPrivSha1() {
        exchange(usm::AuthProtocol::Sha1, usm::PrivProtocol::None, QStringLiteral("authNoPriv-sha"));
    }

    void authPrivSha1Aes128() {
        if (!crypto::aes128CfbStatus())
            QSKIP("AES-128-CFB unavailable (built without QSNMP_WITH_PRIVACY?)");
        exchange(usm::AuthProtocol::Sha1, usm::PrivProtocol::Aes128, QStringLiteral("authPriv-sha-aes"));
    }

    void authPrivMd5Des() {
        if (!crypto::desCbcStatus())
            QSKIP("DES-CBC unavailable (OpenSSL legacy provider not loaded)");
        exchange(usm::AuthProtocol::Md5, usm::PrivProtocol::Des, QStringLiteral("authPriv-md5-des"));
    }
};

QTEST_GUILESS_MAIN(TestInteropV3)
#include "test_interop_v3.moc"
