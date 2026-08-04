// Robustness: the malformed-datagram corpus (gen_corpus.py, RB-* rows of
// docs/compliance.md §10) fired at a live QSnmpAgent.
//
// Blanket rule under test: the agent must never crash, hang, or respond
// to any corpus datagram. Every case is followed by a canary — a valid
// GetRequest with a unique request-id — and the assertion is that the
// next (and only) datagram coming back is the correct canary response.
// That proves, per case: no response to the malformed datagram, agent
// still alive, and correct processing immediately after the attack.
//
// The corpus is generated at test time (python3 stdlib only, no pysnmp;
// deterministic output) so the repo stays binary-free.
#include <QtTest/QtTest>

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QTemporaryDir>
#include <QUdpSocket>

#include <qsnmp/agent.hpp>

using namespace qsnmp;

namespace {

Oid oid(std::string_view dotted) {
    auto parsed = Oid::fromString(dotted);
    Q_ASSERT(parsed);
    return *parsed;
}

QString pythonExecutable() {
    const QByteArray env = qgetenv("QSNMP_INTEROP_PYTHON"); // reuse CI's python if set
    return env.isEmpty() ? QStringLiteral("python3") : QString::fromLocal8Bit(env);
}

} // namespace

class TestRobustnessAgent : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        // --- generate the corpus ---
        QVERIFY(m_dir.isValid());
        QProcess gen;
        gen.start(pythonExecutable(),
                  {QStringLiteral(QSNMP_ROBUSTNESS_DIR) + QStringLiteral("/gen_corpus.py"), m_dir.path()});
        QVERIFY2(gen.waitForFinished(30000) && gen.exitCode() == 0,
                 qPrintable(QString::fromUtf8(gen.readAllStandardError())));

        QFile manifest(m_dir.filePath(QStringLiteral("manifest.json")));
        QVERIFY(manifest.open(QIODevice::ReadOnly));
        const auto doc = QJsonDocument::fromJson(manifest.readAll());
        QVERIFY(doc.isArray());
        m_cases = doc.array();
        QVERIFY2(m_cases.size() >= 79, "corpus unexpectedly small");

        // --- start the agent ---
        QSnmpAgentConfig config;
        config.address = QHostAddress::LocalHost;
        config.port = 0;
        config.readCommunities = {QByteArrayLiteral("public")};
        // Write access needed so the rb12_exception_in_set case reaches
        // RFC 3416 §4.2.5 step (3) wrongType instead of step (1) noAccess.
        config.writeCommunities = {QByteArrayLiteral("public")};
        m_agent = std::make_unique<QSnmpAgent>(std::move(config));
        m_agent->mib().insert(oid("1.3.6.1.4.1.99999.1.2.0"), Value::integer(-12345));
        // Writable target for the rb12_exception_in_set wrongType case.
        m_agent->mib().insertWritable(oid("1.3.6.1.4.1.99999.1.3.0"),
                                      Value::octetString(QByteArrayLiteral("writable")));
        const auto started = m_agent->start();
        QVERIFY2(started.has_value(), qPrintable(started ? QString() : started.error()));

        QVERIFY(m_socket.bind(QHostAddress::LocalHost, 0));
    }

    void cleanupTestCase() {
        if (m_agent)
            m_agent->stop();
    }

    // Whole corpus, one canary per case: the only response after a corpus
    // datagram must be the canary's, and it must be correct.
    //
    // Known deviations (filed, fix pending) are expected to fail — and the
    // test FAILS when they start passing, forcing removal from this map
    // (QEXPECT_FAIL semantics over the aggregated loop).
    void corpusNeverAnswered() {
        // rb6_* removed 2026-06-10: fixed by the ObjectName-limits
        // enforcement (Oid::withinSmiLimits
        // in the agent drop path and Message::validate's encode path).
        const QMap<QString, QString> knownDeviations;

        QStringList failures;
        for (qsizetype i = 0; i < m_cases.size(); ++i) {
            const QJsonObject entry = m_cases[i].toObject();
            const QString file = entry[QStringLiteral("file")].toString();
            const QString expect = entry[QStringLiteral("expect")].toString();
            QFile payload(m_dir.filePath(file));
            QVERIFY(payload.open(QIODevice::ReadOnly));
            const QByteArray attack = payload.readAll();

            sendToAgent(attack);
            const qint32 canaryId = 100000 + qint32(i);
            sendToAgent(canary(canaryId));

            const QList<QByteArray> replies = collectReplies();
            QString problem = checkReplies(replies, canaryId, expect);
            if (!problem.isEmpty() && replies.size() >= 2)
                m_extraAnswers += replies.size() - 1; // corpus answers (counted for stats)

            if (const auto it = knownDeviations.constFind(file); it != knownDeviations.constEnd()) {
                if (problem.isEmpty())
                    failures << QStringLiteral("%1: expected deviation FIXED — remove it from "
                                               "knownDeviations and close %2")
                                    .arg(file, it.value());
                else
                    qInfo("XFAIL %s (%s): %s", qPrintable(file), qPrintable(it.value()), qPrintable(problem));
                continue;
            }
            if (!problem.isEmpty())
                failures << QStringLiteral("%1 [%2]: %3").arg(file, entry[QStringLiteral("id")].toString(), problem);
        }
        QVERIFY2(failures.isEmpty(), qPrintable(QStringLiteral("%1 corpus case(s) misbehaved:\n  %2")
                                                    .arg(failures.size())
                                                    .arg(failures.join(QStringLiteral("\n  ")))));
    }

    // After the entire corpus: the discard paths were exercised and counted,
    // and exactly the canaries were answered [compliance §11 hooks].
    void statsReflectDiscards() {
        const QSnmpAgentStats & stats = m_agent->stats();
        // canaries + the corpus datagrams that were answered (allowed or XFAIL)
        QCOMPARE(qint64(stats.responded), qint64(m_cases.size()) + m_extraAnswers);
        QVERIFY2(stats.silentDrops + stats.authenticationFailures >=
                     quint64(m_cases.size()) - quint64(m_extraAnswers) - 2,
                 qPrintable(QStringLiteral("silentDrops=%1 authFailures=%2 for %3 corpus cases")
                                .arg(stats.silentDrops)
                                .arg(stats.authenticationFailures)
                                .arg(m_cases.size())));
    }

private:
    void sendToAgent(const QByteArray & datagram) {
        m_socket.writeDatagram(datagram, QHostAddress::LocalHost, m_agent->localPort());
    }

    // Valid v2c GetRequest for the integer scalar, with the given request-id.
    QByteArray canary(qint32 requestId) {
        Pdu pdu;
        pdu.type = PduType::GetRequest;
        pdu.requestId = requestId;
        pdu.varbinds = {{oid("1.3.6.1.4.1.99999.1.2.0"), Value::null()}};
        const Message msg{Version::V2c, QByteArrayLiteral("public"), std::move(pdu)};
        const auto encoded = msg.encode();
        Q_ASSERT(encoded.has_value());
        return *encoded;
    }

    // Pump the event loop until the agent has had time to answer; gather
    // everything that comes back. The window after the canary reply is short
    // because loopback UDP is ordered in practice: a reply to the attack
    // datagram would arrive before the canary reply.
    QList<QByteArray> collectReplies() {
        QList<QByteArray> replies;
        QDeadlineTimer deadline(2000);
        while (replies.isEmpty() && !deadline.hasExpired())
            pump(replies, 10);
        pump(replies, 50); // settle: catch any extra datagram after the first
        return replies;
    }

    void pump(QList<QByteArray> & replies, int ms) {
        QEventLoop loop;
        QTimer::singleShot(ms, &loop, &QEventLoop::quit);
        loop.exec();
        while (m_socket.hasPendingDatagrams())
            replies.append(m_socket.receiveDatagram().data());
    }

    QString checkReplies(const QList<QByteArray> & replies, qint32 canaryId, const QString & expect) {
        if (replies.isEmpty())
            return QStringLiteral("agent did not answer the canary (hung or dropped valid request)");

        if (expect == QStringLiteral("error-response")) {
            // The corpus datagram itself must be answered with an
            // error-status Response (team ruling: wrongType for Set-class
            // exception-marker values), then the canary.
            if (replies.size() != 2)
                return QStringLiteral("expected error response + canary, got %1 datagram(s)").arg(replies.size());
            const auto first = Message::decode(replies.first());
            const Pdu * firstPdu = first ? std::get_if<Pdu>(&first->pdu) : nullptr;
            if (!firstPdu || firstPdu->type != PduType::Response || firstPdu->errorStatus != ErrorStatus::WrongType)
                return QStringLiteral("expected wrongType(7) error response, got %1")
                    .arg(!first      ? QStringLiteral("undecodable reply")
                         : !firstPdu ? QStringLiteral("non-Pdu message")
                                     : QStringLiteral("pdu-type=%1 error-status=%2 error-index=%3")
                                           .arg(int(firstPdu->type))
                                           .arg(int(firstPdu->errorStatus))
                                           .arg(firstPdu->errorIndex));
            m_extraAnswers += 1;
        } else if (expect == QStringLiteral("must-answer")) {
            // Valid-SNMP corpus entries (e.g. legal non-minimal length
            // octets, RFC 3417 §8(1)): the corpus datagram MUST be answered.
            if (replies.size() != 2)
                return QStringLiteral("expected an answer + canary, got %1 datagram(s)").arg(replies.size());
            m_extraAnswers += 1;
        } else if (expect == QStringLiteral("answer-allowed")) {
            if (replies.size() > 2)
                return QStringLiteral("%1 datagrams received").arg(replies.size());
            if (replies.size() == 2)
                m_extraAnswers += 1;
        } else if (replies.size() > 1) { // strict discard expectation
            return QStringLiteral("%1 datagrams received — corpus datagram was answered").arg(replies.size());
        }
        const auto decoded = Message::decode(replies.last());
        if (!decoded)
            return QStringLiteral("canary response does not decode");
        const Pdu * pdu = std::get_if<Pdu>(&decoded->pdu);
        if (!pdu || pdu->type != PduType::Response)
            return QStringLiteral("reply is not a Response-PDU");
        if (pdu->requestId != canaryId)
            return QStringLiteral("reply request-id %1, expected canary %2 — corpus datagram was answered")
                .arg(pdu->requestId)
                .arg(canaryId);
        if (pdu->errorStatus != ErrorStatus::NoError || pdu->varbinds.size() != 1 ||
            pdu->varbinds.first().value.integer() != -12345)
            return QStringLiteral("canary answered incorrectly after attack");
        return {};
    }

    QTemporaryDir m_dir;
    QJsonArray m_cases;
    std::unique_ptr<QSnmpAgent> m_agent;
    QUdpSocket m_socket;
    qint64 m_extraAnswers = 0;
};

QTEST_GUILESS_MAIN(TestRobustnessAgent)
#include "test_robustness_agent.moc"
