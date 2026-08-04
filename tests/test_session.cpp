// Manager session tests against a scripted loopback fake agent:
// verbs (get/getNext/getBulk/set), getAll chunking and tooBig recovery,
// typed error mapping, per-varbind v2c exceptions, walk (v1 + v2c,
// termination and loop guard), walkTable row/column grouping, inform
// sender, trap listener (v1 trap, v2c trap, inform acknowledgment), and
// the shallow peekRequestId used for transport correlation.
#include <QtTest/QtTest>

#include <algorithm>
#include <array>
#include <thread>

#include <QNetworkDatagram>
#include <QUdpSocket>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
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
