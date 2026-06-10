// Agent engine tests: scripted manager-side exchanges over loopback covering
// every served PDU type and error path for both SNMPv1 and SNMPv2c, plus the
// MIB registry, notifications (v2c trap, translated v1 trap, inform with
// retransmission) and the coroutine-reader reentrancy regression.
//
// Compliance row references (docs/compliance.md): RAT-1..3, DEV-1 and the
// V2-GET/V2-NEXT/V2-BULK/V2-SET/CX/NT families.
#include <QtTest/QtTest>

#include <QNetworkDatagram>
#include <QUdpSocket>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/agent.hpp>
#include <qsnmp/message.hpp>
#include <qsnmp/transport.hpp>
#include <qsnmp/wire.hpp>

using namespace std::chrono_literals;
using qsnmp::Endpoint;
using qsnmp::ErrorStatus;
using qsnmp::GenericTrap;
using qsnmp::Message;
using qsnmp::Oid;
using qsnmp::Pdu;
using qsnmp::PduType;
using qsnmp::QSnmpAgent;
using qsnmp::QSnmpAgentConfig;
using qsnmp::QSnmpDatagramListener;
using qsnmp::QSnmpMibRegistry;
using qsnmp::QSnmpNotifyError;
using qsnmp::QSnmpRetryPolicy;
using qsnmp::QSnmpSystemGroup;
using qsnmp::QSnmpTransport;
using qsnmp::QSnmpTrapTarget;
using qsnmp::TrapPduV1;
using qsnmp::Value;
using qsnmp::VarBind;
using qsnmp::Version;
using QtCoroutine::QTask;
using QtCoroutine::waitFor;

namespace {

Oid oid(const char * dotted) {
    auto parsed = Oid::fromString(std::string_view(dotted));
    Q_ASSERT(parsed.has_value());
    return *parsed;
}

Message makeRequest(PduType type, Version version, const QList<VarBind> & varbinds,
                    const QByteArray & community = QByteArrayLiteral("public")) {
    Pdu pdu;
    pdu.type = type;
    pdu.varbinds = varbinds;
    return Message{version, community, std::move(pdu)};
}

Message makeBulk(qint32 nonRepeaters, qint32 maxRepetitions, const QList<VarBind> & varbinds,
                 const QByteArray & community = QByteArrayLiteral("public")) {
    Pdu pdu;
    pdu.type = PduType::GetBulkRequest;
    pdu.nonRepeaters = nonRepeaters;
    pdu.maxRepetitions = maxRepetitions;
    pdu.varbinds = varbinds;
    return Message{Version::V2c, community, std::move(pdu)};
}

Message makeSet(const char * name, Value v, Version version = Version::V2c,
                const QByteArray & community = QByteArrayLiteral("private")) {
    return makeRequest(PduType::SetRequest, version, {VarBind{oid(name), std::move(v)}}, community);
}

QList<VarBind> names(std::initializer_list<const char *> oids) {
    QList<VarBind> out;
    for (const char * o : oids)
        out.append(VarBind{oid(o), Value::null()});
    return out;
}

const Pdu & pduOf(const Message & msg) {
    return std::get<Pdu>(msg.pdu);
}

// A small deterministic MIB:
//   .1.3.6.1.2.1.1.1.0          sysDescr   OctetString "qsnmp test agent"
//   .1.3.6.1.2.1.2.2.1.10.1/2   table      Counter32 1111 / 2222
//   .1.3.6.1.4.1.4242.1.0       c64        Counter64 max (v1-invisible)
//   .1.3.6.1.4.1.4242.2.0       rw         Integer 7, writable
void populate(QSnmpMibRegistry & mib) {
    mib.insert(oid("1.3.6.1.2.1.1.1.0"), Value::octetString(QByteArrayLiteral("qsnmp test agent")));
    mib.insert(oid("1.3.6.1.2.1.2.2.1.10.1"), Value::counter32(1111));
    mib.insert(oid("1.3.6.1.2.1.2.2.1.10.2"), Value::counter32(2222));
    mib.insert(oid("1.3.6.1.4.1.4242.1.0"), Value::counter64(Q_UINT64_C(18446744073709551615)));
    mib.insertWritable(oid("1.3.6.1.4.1.4242.2.0"), Value::integer(7));
}

// The scripted manager: encodes a request, sends it to the agent, awaits the
// correlated response (QSnmpTransport handles request-id matching), decodes.
class ScriptedManager {
public:
    ScriptedManager()
        : m_transport(qsnmp::peekRequestId) {
        const auto opened = m_transport.open(QHostAddress::LocalHost);
        Q_ASSERT(opened.has_value());
    }

    // One request/response exchange; nullopt on timeout or undecodable reply.
    std::optional<Message> exchange(const QSnmpAgent & agent, Message request,
                                    std::chrono::milliseconds timeout = 1000ms) {
        Pdu & pdu = std::get<Pdu>(request.pdu);
        if (pdu.requestId == 0)
            pdu.requestId = m_transport.allocateRequestId();
        const auto encoded = request.encode();
        if (!encoded.has_value())
            return std::nullopt;
        const Endpoint to{QHostAddress(QHostAddress::LocalHost), agent.localPort()};
        auto task = m_transport.sendRequest(*encoded, to, pdu.requestId, QSnmpRetryPolicy{timeout, 0});
        auto response = waitFor(task);
        if (!response.has_value())
            return std::nullopt;
        auto decoded = Message::decode(*response);
        if (!decoded.has_value())
            return std::nullopt;
        return *decoded;
    }

    // Sends raw bytes from a one-shot socket; returns the first datagram that
    // comes back within `wait` (nullopt = silence, the silent-drop verdict).
    static std::optional<QByteArray> exchangeRaw(const QSnmpAgent & agent, const QByteArray & payload,
                                                 std::chrono::milliseconds wait = 150ms) {
        QUdpSocket socket;
        const bool bound = socket.bind(QHostAddress::LocalHost, 0);
        Q_ASSERT(bound);
        socket.writeDatagram(payload, QHostAddress::LocalHost, agent.localPort());
        QEventLoop loop;
        std::optional<QByteArray> reply;
        QObject::connect(&socket, &QUdpSocket::readyRead, &loop, [&] {
            reply = socket.receiveDatagram().data();
            loop.quit();
        });
        QTimer::singleShot(wait, &loop, &QEventLoop::quit);
        loop.exec();
        return reply;
    }

    static bool answers(const QSnmpAgent & agent, const Message & request, std::chrono::milliseconds wait = 150ms) {
        const auto encoded = request.encode();
        Q_ASSERT(encoded.has_value());
        return exchangeRaw(agent, *encoded, wait).has_value();
    }

private:
    QSnmpTransport m_transport;
};

// Rewrites the message version byte in encoded BER — for hybrids our own
// encoder rightly refuses to produce (GetBulk-in-v1, Counter64-in-v1).
QByteArray spliceVersion(QByteArray bytes, char version) {
    const auto lengthAt = bytes.indexOf('\x01', 2); // version INTEGER's length byte
    Q_ASSERT(lengthAt > 0);
    bytes[lengthAt + 1] = version;
    return bytes;
}

// A scripted notification receiver on an ephemeral loopback port.
struct Receiver {
    Receiver() {
        const auto bound = listener.bind(QHostAddress::LocalHost);
        Q_ASSERT(bound.has_value());
    }
    QSnmpTrapTarget target(Version version, const QByteArray & community = QByteArrayLiteral("public")) {
        return QSnmpTrapTarget{{QHostAddress(QHostAddress::LocalHost), listener.localPort()}, community, version};
    }
    std::optional<Message> awaitOne() {
        auto d = waitFor(listener.next());
        if (!d.has_value())
            return std::nullopt;
        auto decoded = Message::decode(d->data());
        if (!decoded.has_value())
            return std::nullopt;
        return *decoded;
    }
    QSnmpDatagramListener listener;
};

// Started agent on an ephemeral loopback port with the standard fixture.
struct Fixture {
    explicit Fixture(QSnmpAgentConfig config = defaultConfig())
        : agent(std::move(config)) {
        populate(agent.mib());
        const auto started = agent.start();
        Q_ASSERT(started.has_value());
    }
    static QSnmpAgentConfig defaultConfig() {
        QSnmpAgentConfig config;
        config.address = QHostAddress::LocalHost;
        config.port = 0;
        config.writeCommunities = {QByteArrayLiteral("private")};
        return config;
    }
    QSnmpAgent agent;
    ScriptedManager manager;
};

} // namespace

class TestAgent : public QObject {
    Q_OBJECT

private slots:

    // ---- v2c GetRequest ------------------------------------------

    void getExact() {
        Fixture f;
        auto resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetRequest, Version::V2c,
                                 names({"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.4242.1.0", "1.3.6.1.4.1.4242.2.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.type, PduType::Response);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(pdu.errorIndex, 0);
        QCOMPARE(pdu.varbinds.size(), 3);
        QCOMPARE(pdu.varbinds[0].value.octetString(), QByteArrayLiteral("qsnmp test agent"));
        QCOMPARE(pdu.varbinds[1].value.counter64(), Q_UINT64_C(18446744073709551615));
        QCOMPARE(pdu.varbinds[2].value.integer(), 7);
    }

    void getEchoesRequestId() {
        Fixture f;
        auto request = makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.1.0"}));
        std::get<Pdu>(request.pdu).requestId = -123456789; // negative ids are legal Integer32
        auto resp = f.manager.exchange(f.agent, request);
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).requestId, -123456789);
    }

    void getMissClassification() { // RAT-1
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c,
                                                            names({
                                                                "1.3.6.1.2.1.1.1",     // prefix of sysDescr.0
                                                                "1.3.6.1.2.1.1.1.0.5", // extends sysDescr.0
                                                                "1.3.6.1.9.9.9.0",     // unrelated
                                                            })));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError); // per-varbind exceptions, not an error
        QCOMPARE(pdu.varbinds[0].value.type(), Value::Type::NoSuchInstance);
        QCOMPARE(pdu.varbinds[1].value.type(), Value::Type::NoSuchInstance);
        QCOMPARE(pdu.varbinds[2].value.type(), Value::Type::NoSuchObject);
        QCOMPARE(pdu.varbinds[2].oid, oid("1.3.6.1.9.9.9.0")); // names echoed
    }

    void getEmptyVarbindList() {
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c, {}));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
        QCOMPARE(pduOf(*resp).varbinds.size(), 0);
    }

    void getSyncAndAsyncReaders() {
        Fixture f;
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.3.0"),
                             QSnmpMibRegistry::SyncReader([] { return Value::gauge32(42); }));
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.4.0"), QSnmpMibRegistry::AsyncReader([]() -> QTask<Value> {
                                 co_await QtCoroutine::sleep(10ms); // genuinely suspends
                                 co_return Value::timeTicks(777);
                             }));
        auto resp = f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c,
                                                            names({"1.3.6.1.4.1.4242.3.0", "1.3.6.1.4.1.4242.4.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).varbinds[0].value.gauge32(), 42U);
        QCOMPARE(pduOf(*resp).varbinds[1].value.timeTicks(), 777U);
    }

    void getThrowingReaderIsGenErr() {
        Fixture f;
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.3.0"),
                             QSnmpMibRegistry::SyncReader([]() -> Value { throw std::runtime_error("boom"); }));
        auto resp = f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c,
                                                            names({"1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.4242.3.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::GenErr);
        QCOMPARE(pdu.errorIndex, 2);                               // 1-based failed binding
        QCOMPARE(pdu.varbinds[1].value.type(), Value::Type::Null); // request list echoed
    }

    // ---- v2c GetNextRequest --------------------------------------

    void getNextWalksInMibOrder() {
        Fixture f;
        auto resp =
            f.manager.exchange(f.agent, makeRequest(PduType::GetNextRequest, Version::V2c, names({"1.3.6.1.2.1.1"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).varbinds[0].oid, oid("1.3.6.1.2.1.1.1.0"));

        resp = f.manager.exchange(f.agent,
                                  makeRequest(PduType::GetNextRequest, Version::V2c, names({"1.3.6.1.2.1.1.1.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).varbinds[0].oid, oid("1.3.6.1.2.1.2.2.1.10.1"));
        QCOMPARE(pduOf(*resp).varbinds[0].value.counter32(), 1111U);

        // exact-match name is EXCLUDED (strict successor)
        resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetNextRequest, Version::V2c, names({"1.3.6.1.2.1.2.2.1.10.1"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).varbinds[0].oid, oid("1.3.6.1.2.1.2.2.1.10.2"));
    }

    void getNextEndOfMibView() {
        Fixture f;
        auto resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetNextRequest, Version::V2c, names({"1.3.6.1.4.1.4242.2.0", "2.99"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(pdu.varbinds[0].value.type(), Value::Type::EndOfMibView);
        QCOMPARE(pdu.varbinds[0].oid, oid("1.3.6.1.4.1.4242.2.0")); // request name echoed
        QCOMPARE(pdu.varbinds[1].value.type(), Value::Type::EndOfMibView);
        QCOMPARE(pdu.varbinds[1].oid, oid("2.99"));
    }

    // ---- v2c GetBulkRequest --------------------------------------

    void getBulkRepetitions() {
        Fixture f;
        // N=1 non-repeater, R=1 repeater, M=3
        auto resp = f.manager.exchange(f.agent, makeBulk(1, 3, names({"1.3.6.1.2.1.1", "1.3.6.1.2.1.2.2.1.10"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        // 1 non-repeater + 3 repetitions of 1 repeater = 4 bindings
        QCOMPARE(pdu.varbinds.size(), 4);
        QCOMPARE(pdu.varbinds[0].oid, oid("1.3.6.1.2.1.1.1.0"));
        QCOMPARE(pdu.varbinds[1].oid, oid("1.3.6.1.2.1.2.2.1.10.1"));
        QCOMPARE(pdu.varbinds[2].oid, oid("1.3.6.1.2.1.2.2.1.10.2"));
        QCOMPARE(pdu.varbinds[3].oid, oid("1.3.6.1.4.1.4242.1.0")); // wrapped past the table
    }

    void getBulkEarlyEndOfMib() { // §4.2.3 reason (2)
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeBulk(0, 100, names({"1.3.6.1.4.1.4242.2.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.varbinds.size(), 1); // one endOfMibView, not 100
        QCOMPARE(pdu.varbinds[0].value.type(), Value::Type::EndOfMibView);
    }

    void getBulkNegativeFieldsClampToZero() {
        Fixture f;
        // our encoder refuses negative bulk fields, so hand-build the wire PDU
        qsnmp::wire::message wm;
        wm.version = qsnmp::wire::version_2c;
        wm.community = asn1::bytes::copy(asn1::buffer_view(std::string_view{"public"}));
        wm.data = asn1::implicit<5, qsnmp::wire::bulk_pdu>{
            {777, -5, -3, {qsnmp::wire::var_bind{*asn1::oid::parse("1.3.6.1.2.1.1"), asn1::null}}}};
        const auto encoded = qsnmp::wire::encode(wm);
        QVERIFY(encoded.has_value());
        const auto reply = ScriptedManager::exchangeRaw(
            f.agent, QByteArray(reinterpret_cast<const char *>(encoded->data()), qsizetype(encoded->size())), 500ms);
        QVERIFY(reply.has_value());
        const auto decoded = Message::decode(*reply);
        QVERIFY(decoded.has_value());
        const Pdu & pdu = pduOf(*decoded);
        QCOMPARE(pdu.requestId, 777);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(pdu.varbinds.size(), 0); // N=0, M=0: nothing requested
    }

    void getBulkTrimsToMaxMessageSizeNeverTooBig() { // RAT-2, V2-BULK-4
        QSnmpAgentConfig config = Fixture::defaultConfig();
        config.maxMessageSize = qsnmp::minimumMessageSize; // 484: tight but valid
        Fixture f(config);
        for (int k = 1; k <= 80; ++k) // ~45 encoded bytes per row: far beyond 484
            f.agent.mib().insert(oid(QByteArrayLiteral("1.3.6.1.4.1.4242.10.").append(QByteArray::number(k))),
                                 Value::octetString(QByteArray(24, 'v')));
        auto resp = f.manager.exchange(f.agent, makeBulk(0, 100, names({"1.3.6.1.4.1.4242.10"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError); // NEVER tooBig (RAT-2)
        QVERIFY(!pdu.varbinds.isEmpty());
        QVERIFY(pdu.varbinds.size() < 80); // trimmed
        const auto reEncoded = resp->encode();
        QVERIFY(reEncoded.has_value());
        QVERIFY(reEncoded->size() <= qsnmp::minimumMessageSize); // never exceeds the limit
    }

    // ---- v2c SetRequest ------------------------------------------

    void setStaticWritable() {
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::integer(99)));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
        QCOMPARE(pduOf(*resp).varbinds[0].value.integer(), 99); // response mirrors the request
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 99);
    }

    void setWrongTypeOnStatic() {
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::octetString("nope")));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::WrongType);
        QCOMPARE(pduOf(*resp).errorIndex, 1);
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 7); // untouched
    }

    void setNotWritableAndMissing() {
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.2.1.1.1.0", Value::octetString("x")));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NotWritable); // exists, read-only

        resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.9.9.9.0", Value::integer(1)));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NotWritable); // does not exist
    }

    void setNoAccessWithReadOnlyCommunity() {
        Fixture f;
        auto resp =
            f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::integer(1), Version::V2c, "public"));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoAccess);
        QCOMPARE(pduOf(*resp).errorIndex, 1);
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 7);
    }

    void setCustomHandlerTestAndCommit() {
        Fixture f;
        int committed = -1;
        QSnmpMibRegistry::WriteHandler handler;
        handler.expectedType = Value::Type::Integer;
        handler.test = [](const Value & v) -> std::expected<void, ErrorStatus> {
            if (*v.integer() < 0 || *v.integer() > 100)
                return std::unexpected(ErrorStatus::WrongValue);
            return {};
        };
        handler.commit = [&committed](const Value & v) {
            committed = *v.integer();
            return true;
        };
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.5.0"),
                             QSnmpMibRegistry::SyncReader([&committed] { return Value::integer(committed); }), handler);

        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.5.0", Value::integer(55)));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
        QCOMPARE(committed, 55);

        resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.5.0", Value::integer(101)));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::WrongValue); // test() verdict passes through
        QCOMPARE(committed, 55);

        resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.5.0", Value::gauge32(5)));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::WrongType); // expectedType pre-check
    }

    void setTwoPhaseAtomicity() { // first binding valid, second fails phase 1: NOTHING commits
        Fixture f;
        auto request = makeRequest(PduType::SetRequest, Version::V2c,
                                   {VarBind{oid("1.3.6.1.4.1.4242.2.0"), Value::integer(50)},
                                    VarBind{oid("1.3.6.1.2.1.1.1.0"), Value::octetString("ro")}},
                                   QByteArrayLiteral("private"));
        auto resp = f.manager.exchange(f.agent, request);
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NotWritable);
        QCOMPARE(pduOf(*resp).errorIndex, 2);
        QCOMPARE(pduOf(*resp).varbinds.size(), 2);                                      // request list echoed
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 7); // phase 2 never ran
    }

    void setCommitFailureRollsBack() {
        Fixture f;
        bool undoCalled = false;
        QSnmpMibRegistry::WriteHandler failing;
        failing.commit = [](const Value &) { return false; };
        failing.undo = [&undoCalled] {
            undoCalled = true;
            return true;
        };
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.6.0"), QSnmpMibRegistry::SyncReader([] { return Value::null(); }),
                             failing);

        // static commit succeeds first, then the handler's commit fails ->
        // commitFailed at index 2 and the static value must roll back
        auto request = makeRequest(PduType::SetRequest, Version::V2c,
                                   {VarBind{oid("1.3.6.1.4.1.4242.2.0"), Value::integer(31)},
                                    VarBind{oid("1.3.6.1.4.1.4242.6.0"), Value::integer(1)}},
                                   QByteArrayLiteral("private"));
        auto resp = f.manager.exchange(f.agent, request);
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::CommitFailed);
        QCOMPARE(pduOf(*resp).errorIndex, 2);
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 7); // rolled back
        QVERIFY(!undoCalled); // the failing binding itself never committed
    }

    void setUndoFailure() {
        Fixture f;
        QSnmpMibRegistry::WriteHandler committedNoUndo; // commits fine, cannot undo
        committedNoUndo.commit = [](const Value &) { return true; };
        QSnmpMibRegistry::WriteHandler failing;
        failing.commit = [](const Value &) { return false; };
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.6.0"), QSnmpMibRegistry::SyncReader([] { return Value::null(); }),
                             committedNoUndo);
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.7.0"), QSnmpMibRegistry::SyncReader([] { return Value::null(); }),
                             failing);
        auto request = makeRequest(PduType::SetRequest, Version::V2c,
                                   {VarBind{oid("1.3.6.1.4.1.4242.6.0"), Value::integer(1)},
                                    VarBind{oid("1.3.6.1.4.1.4242.7.0"), Value::integer(2)}},
                                   QByteArrayLiteral("private"));
        auto resp = f.manager.exchange(f.agent, request);
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::UndoFailed);
        QCOMPARE(pduOf(*resp).errorIndex, 0); // §4.2.5: undoFailed -> error-index zero
    }

    // ---- tooBig (Get/GetNext/Set only) ---------------------------

    void getTooBigHasEmptyBindings() { // V2-GET-6
        QSnmpAgentConfig config = Fixture::defaultConfig();
        config.maxMessageSize = qsnmp::minimumMessageSize;
        Fixture f(config);
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.8.0"), Value::octetString(QByteArray(600, 'x')));
        auto resp = f.manager.exchange(f.agent,
                                       makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.4.1.4242.8.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::TooBig);
        QCOMPARE(pdu.errorIndex, 0);
        QCOMPARE(pdu.varbinds.size(), 0); // EMPTY bindings, not the echo
    }

    void setTooBigPrecheck() { // §4.2.5 first step: refused before phase 1 runs
        QSnmpAgentConfig config = Fixture::defaultConfig();
        config.maxMessageSize = qsnmp::minimumMessageSize;
        Fixture f(config);
        bool touched = false;
        QSnmpMibRegistry::WriteHandler handler;
        handler.test = [&touched](const Value &) -> std::expected<void, ErrorStatus> {
            touched = true;
            return {};
        };
        handler.commit = [&touched](const Value &) {
            touched = true;
            return true;
        };
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.9.0"), QSnmpMibRegistry::SyncReader([] { return Value::null(); }),
                             handler);
        auto resp =
            f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.9.0", Value::octetString(QByteArray(600, 'y'))));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::TooBig);
        QCOMPARE(pduOf(*resp).varbinds.size(), 0);
        QVERIFY(!touched); // neither validation nor commit ever ran
    }

    void v1TooBigDeviation() { // DEV-1: empty bindings + error-index 0 in v1 too
        QSnmpAgentConfig config = Fixture::defaultConfig();
        config.maxMessageSize = qsnmp::minimumMessageSize;
        Fixture f(config);
        f.agent.mib().insert(oid("1.3.6.1.4.1.4242.8.0"), Value::octetString(QByteArray(600, 'x')));
        auto resp =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V1, names({"1.3.6.1.4.1.4242.8.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(resp->version, Version::V1);
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::TooBig);
        QCOMPARE(pduOf(*resp).errorIndex, 0);
        QCOMPARE(pduOf(*resp).varbinds.size(), 0);
    }

    // ---- SNMPv1 semantics (RFC 1157, RFC 3584; RAT-3) ------------

    void v1GetMissIsNoSuchName() {
        Fixture f;
        auto resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetRequest, Version::V1, names({"1.3.6.1.2.1.1.1.0", "1.3.6.1.9.9.9.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoSuchName);
        QCOMPARE(pdu.errorIndex, 2);
        QCOMPARE(pdu.varbinds.size(), 2);                          // original list echoed...
        QCOMPARE(pdu.varbinds[0].value.type(), Value::Type::Null); // ...without values
    }

    void v1GetCounter64IsNoSuchName() { // RFC 3584 §4.2.2.1
        Fixture f;
        auto resp =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V1, names({"1.3.6.1.4.1.4242.1.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoSuchName);
        QCOMPARE(pduOf(*resp).errorIndex, 1);
    }

    void v1GetNextSkipsCounter64() { // RFC 3584 §4.2.2.1: invisible, not an error
        Fixture f;
        // v2c sees the Counter64 row...
        auto resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetNextRequest, Version::V2c, names({"1.3.6.1.2.1.2.2.1.10.2"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).varbinds[0].oid, oid("1.3.6.1.4.1.4242.1.0"));
        // ...v1 walks straight past it to the writable Integer
        resp = f.manager.exchange(f.agent,
                                  makeRequest(PduType::GetNextRequest, Version::V1, names({"1.3.6.1.2.1.2.2.1.10.2"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
        QCOMPARE(pduOf(*resp).varbinds[0].oid, oid("1.3.6.1.4.1.4242.2.0"));
        QCOMPARE(pduOf(*resp).varbinds[0].value.integer(), 7);
    }

    void v1GetNextEndOfMibIsNoSuchName() {
        Fixture f;
        auto resp = f.manager.exchange(
            f.agent, makeRequest(PduType::GetNextRequest, Version::V1, names({"1.3.6.1.4.1.4242.2.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoSuchName);
        QCOMPARE(pduOf(*resp).errorIndex, 1);
    }

    void v1SetErrorTranslation() { // RFC 3584 §4.4
        Fixture f;
        // wrongType -> badValue
        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::octetString("x"), Version::V1));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::BadValue);
        QCOMPARE(pduOf(*resp).errorIndex, 1);
        // notWritable -> noSuchName
        resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.2.1.1.1.0", Value::octetString("x"), Version::V1));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoSuchName);
        // noAccess (read-only community) -> noSuchName
        resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::integer(1), Version::V1, "public"));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoSuchName);
    }

    void v1SetStillWorks() {
        Fixture f;
        auto resp = f.manager.exchange(f.agent, makeSet("1.3.6.1.4.1.4242.2.0", Value::integer(12), Version::V1));
        QVERIFY(resp.has_value());
        QCOMPARE(resp->version, Version::V1);
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 12);
    }

    // ---- silent-drop cases ---------------------------------------

    void dropsGarbageDatagram() {
        Fixture f;
        const auto dropsBefore = f.agent.stats().silentDrops;
        QVERIFY(!ScriptedManager::exchangeRaw(f.agent, QByteArrayLiteral("\x30\x03not-ber")).has_value());
        QCOMPARE(f.agent.stats().silentDrops, dropsBefore + 1);
    }

    void dropsUnknownCommunitySilently() {
        Fixture f;
        Endpoint seenFrom;
        QByteArray seenCommunity;
        f.agent.setAuthenticationFailureHandler([&](const Endpoint & from, const QByteArray & community) {
            seenFrom = from;
            seenCommunity = community;
        });
        auto request = makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.1.0"}), "wrong");
        std::get<Pdu>(request.pdu).requestId = 7;
        QVERIFY(!ScriptedManager::answers(f.agent, request)); // NO response of any kind
        QCOMPARE(f.agent.stats().authenticationFailures, quint64(1));
        QCOMPARE(seenCommunity, QByteArrayLiteral("wrong"));
        QVERIFY(seenFrom.port != 0);
    }

    void dropsGetBulkInV1Message() {
        Fixture f;
        auto bulk = makeBulk(0, 2, names({"1.3.6.1.2.1.1"}));
        std::get<Pdu>(bulk.pdu).requestId = 99;
        const auto encoded = bulk.encode();
        QVERIFY(encoded.has_value());
        const auto dropsBefore = f.agent.stats().silentDrops;
        QVERIFY(!ScriptedManager::exchangeRaw(f.agent, spliceVersion(*encoded, '\x00')).has_value());
        QCOMPARE(f.agent.stats().silentDrops, dropsBefore + 1);
    }

    void dropsV1RequestCarryingCounter64() { // RFC 3584 §4.2.2.1 (RB-7)
        Fixture f;
        // a v1 Set whose value is Counter64 is ill-formed and must not be
        // answered: encode legally as v2c, then splice the version byte
        auto request =
            makeRequest(PduType::SetRequest, Version::V2c, {VarBind{oid("1.3.6.1.4.1.4242.2.0"), Value::counter64(1)}},
                        QByteArrayLiteral("private"));
        std::get<Pdu>(request.pdu).requestId = 99;
        const auto encoded = request.encode();
        QVERIFY(encoded.has_value());
        QVERIFY(!ScriptedManager::exchangeRaw(f.agent, spliceVersion(*encoded, '\x00')).has_value());
    }

    void dropsSmiViolatingOids() { // RB-6, task #14: RFC 3416 §4.1 ObjectName limits
        Fixture f;
        // our encoder refuses such OIDs (the inverse guard, asserted below),
        // so build the attack datagrams at the wire layer
        const auto attack = [&](asn1::oid name) {
            qsnmp::wire::message wm;
            wm.version = qsnmp::wire::version_2c;
            wm.community = asn1::bytes::copy(asn1::buffer_view(std::string_view{"public"}));
            wm.data =
                asn1::implicit<0, qsnmp::wire::pdu>{{4242, 0, 0, {qsnmp::wire::var_bind{std::move(name), asn1::null}}}};
            const auto encoded = qsnmp::wire::encode(wm);
            QVERIFY2(encoded.has_value(), "wire encode of the attack datagram failed");
            const auto dropsBefore = f.agent.stats().silentDrops;
            QVERIFY(!ScriptedManager::exchangeRaw(f.agent, QByteArray(reinterpret_cast<const char *>(encoded->data()),
                                                                      qsizetype(encoded->size())))
                         .has_value());
            QCOMPARE(f.agent.stats().silentDrops, dropsBefore + 1);
        };
        std::vector<std::uint64_t> manyArcs{1, 3};
        manyArcs.resize(200, 6);                           // 200 sub-identifiers (max 128)
        attack(asn1::oid(std::move(manyArcs)));            // mirrors corpus rb6_oid_200_subids
        attack(asn1::oid({1, 3, std::uint64_t(1) << 33})); // sub-identifier 2^33

        // inverse guard: qsnmp never ENCODES an SMI-violating OID
        std::vector<quint64> arcs{1, 3};
        arcs.resize(200, 6);
        auto request = makeRequest(PduType::GetRequest, Version::V2c, {VarBind{Oid(std::move(arcs)), Value::null()}});
        QVERIFY(!request.encode().has_value());
    }

    void dropsNonRequestPdus() {
        Fixture f;
        const auto dropsBefore = f.agent.stats().silentDrops;
        auto response = makeRequest(PduType::Response, Version::V2c, names({"1.3.6.1.2.1.1.1.0"}));
        std::get<Pdu>(response.pdu).requestId = 1;
        QVERIFY(!ScriptedManager::answers(f.agent, response));
        QCOMPARE(f.agent.stats().silentDrops, dropsBefore + 1);
    }

    // ---- the coroutine-reentrancy regression ---------------------

    // An AsyncReader that mutates the registry WHILE a GetBulk walk is
    // suspended on it: the engine must not hold iterators across the
    // suspension — the walk continues from its OID cursor over the mutated
    // map, so there is no crash, no stale row, and the response reflects the
    // new registry state.
    void registryMutationDuringSuspendedBulkWalk() {
        Fixture f;
        QSnmpAgent & agent = f.agent;
        agent.mib().insert(oid("1.3.6.1.4.1.4242.0.1"), QSnmpMibRegistry::AsyncReader([&agent]() -> QTask<Value> {
                               co_await QtCoroutine::sleep(10ms); // the walk is suspended right here
                               agent.mib().remove(oid("1.3.6.1.4.1.4242.0.3"));
                               agent.mib().insert(oid("1.3.6.1.4.1.4242.0.4"), Value::integer(4));
                               co_return Value::integer(1);
                           }));
        agent.mib().insert(oid("1.3.6.1.4.1.4242.0.2"), Value::integer(2));
        agent.mib().insert(oid("1.3.6.1.4.1.4242.0.3"), Value::integer(3));

        auto resp = f.manager.exchange(f.agent, makeBulk(0, 3, names({"1.3.6.1.4.1.4242.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(pdu.varbinds.size(), 3);
        QCOMPARE(pdu.varbinds[0].oid, oid("1.3.6.1.4.1.4242.0.1"));
        QCOMPARE(pdu.varbinds[1].oid, oid("1.3.6.1.4.1.4242.0.2"));
        // .3 was removed while the walk was suspended on .1; .4 took its place
        QCOMPARE(pdu.varbinds[2].oid, oid("1.3.6.1.4.1.4242.0.4"));
        QCOMPARE(pdu.varbinds[2].value.integer(), 4);
    }

    // ---- system group --------------------------------------------

    void systemGroup() {
        Fixture f;
        QSnmpSystemGroup sys;
        sys.descr = "qsnmp";
        sys.objectId = oid("1.3.6.1.4.1.4242");
        sys.contact = "ops@example.org";
        sys.name = "test-host";
        sys.location = "rack 7";
        f.agent.enableSystemGroup(sys);

        auto resp = f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c,
                                                            names({"1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0",
                                                                   "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0"})));
        QVERIFY(resp.has_value());
        const Pdu & pdu = pduOf(*resp);
        QCOMPARE(pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(pdu.varbinds[0].value.octetString(), QByteArrayLiteral("qsnmp"));
        QCOMPARE(pdu.varbinds[1].value.oid(), oid("1.3.6.1.4.1.4242"));
        QCOMPARE(pdu.varbinds[2].value.type(), Value::Type::TimeTicks); // auto-ticking
        QCOMPARE(pdu.varbinds[3].value.octetString(), QByteArrayLiteral("test-host"));

        // sysName is read-write (RFC 3418)
        auto set = f.manager.exchange(f.agent, makeSet("1.3.6.1.2.1.1.5.0", Value::octetString("renamed")));
        QVERIFY(set.has_value());
        QCOMPARE(pduOf(*set).errorStatus, ErrorStatus::NoError);
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.2.1.1.5.0"))->octetString(), QByteArrayLiteral("renamed"));
    }

    void sysUpTimeTicks() {
        Fixture f;
        f.agent.enableSystemGroup(QSnmpSystemGroup{});
        auto first =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.3.0"})));
        QVERIFY(first.has_value());
        QTest::qWait(30); // >= 3 TimeTicks
        auto second =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.3.0"})));
        QVERIFY(second.has_value());
        QVERIFY(*pduOf(*second).varbinds[0].value.timeTicks() > *pduOf(*first).varbinds[0].value.timeTicks());
    }

    // ---- notifications -------------------------------------------

    void sendsV2Trap() {
        Fixture f;
        Receiver receiver;
        const auto sent = f.agent.sendTrap(receiver.target(Version::V2c), oid("1.3.6.1.6.3.1.1.5.4"), // linkUp
                                           {VarBind{oid("1.3.6.1.2.1.2.2.1.1.3"), Value::integer(3)}});
        QVERIFY(sent.has_value());
        auto msg = receiver.awaitOne();
        QVERIFY(msg.has_value());
        QCOMPARE(msg->version, Version::V2c);
        QCOMPARE(msg->community, QByteArrayLiteral("public"));
        const Pdu & pdu = pduOf(*msg);
        QCOMPARE(pdu.type, PduType::TrapV2);
        QCOMPARE(pdu.varbinds.size(), 3); // sysUpTime.0 + snmpTrapOID.0 + payload
        QCOMPARE(pdu.varbinds[0].oid, oid("1.3.6.1.2.1.1.3.0"));
        QCOMPARE(pdu.varbinds[0].value.type(), Value::Type::TimeTicks);
        QCOMPARE(pdu.varbinds[1].oid, oid("1.3.6.1.6.3.1.1.4.1.0"));
        QCOMPARE(pdu.varbinds[1].value.oid(), oid("1.3.6.1.6.3.1.1.5.4"));
        QCOMPARE(pdu.varbinds[2].value.integer(), 3);
    }

    void sendsV1TrapStandardTranslation() { // RFC 3584 §3.2: coldStart
        Fixture f;
        Receiver receiver;
        const auto sent = f.agent.sendTrap(receiver.target(Version::V1), oid("1.3.6.1.6.3.1.1.5.1"));
        QVERIFY(sent.has_value());
        auto msg = receiver.awaitOne();
        QVERIFY(msg.has_value());
        QCOMPARE(msg->version, Version::V1);
        const auto * trap = std::get_if<TrapPduV1>(&msg->pdu);
        QVERIFY(trap != nullptr);
        QCOMPARE(trap->genericTrap, GenericTrap::ColdStart);
        QCOMPARE(trap->specificTrap, 0);
        QCOMPARE(trap->enterprise, oid("1.3.6.1.6.3.1.1.5")); // snmpTraps
    }

    void sendsV1TrapEnterpriseTranslation() { // §3.2: next-to-last arc rules
        Fixture f;
        Receiver receiver;
        // next-to-last arc is 0 -> strip two arcs
        auto sent = f.agent.sendTrap(receiver.target(Version::V1), oid("1.3.6.1.4.1.4242.0.17"));
        QVERIFY(sent.has_value());
        auto msg = receiver.awaitOne();
        QVERIFY(msg.has_value());
        const auto * trap = std::get_if<TrapPduV1>(&msg->pdu);
        QVERIFY(trap != nullptr);
        QCOMPARE(trap->genericTrap, GenericTrap::EnterpriseSpecific);
        QCOMPARE(trap->specificTrap, 17);
        QCOMPARE(trap->enterprise, oid("1.3.6.1.4.1.4242"));

        // next-to-last arc non-zero -> strip one arc
        sent = f.agent.sendTrap(receiver.target(Version::V1), oid("1.3.6.1.4.1.4242.9.23"));
        QVERIFY(sent.has_value());
        msg = receiver.awaitOne();
        QVERIFY(msg.has_value());
        const auto * trap2 = std::get_if<TrapPduV1>(&msg->pdu);
        QVERIFY(trap2 != nullptr);
        QCOMPARE(trap2->specificTrap, 23);
        QCOMPARE(trap2->enterprise, oid("1.3.6.1.4.1.4242.9"));
    }

    void v1TrapRefusesCounter64() { // RFC 3584 §3.2 (6)
        Fixture f;
        Receiver receiver;
        const auto sent = f.agent.sendTrap(receiver.target(Version::V1), oid("1.3.6.1.4.1.4242.0.1"),
                                           {VarBind{oid("1.3.6.1.4.1.4242.1.0"), Value::counter64(1)}});
        QVERIFY(!sent.has_value());
        QCOMPARE(sent.error().kind, QSnmpNotifyError::Kind::InvalidArgument);
    }

    void sendsV1TrapDirect() {
        Fixture f;
        Receiver receiver;
        const auto sent =
            f.agent.sendTrapV1(receiver.target(Version::V1), oid("1.3.6.1.4.1.4242"), GenericTrap::LinkDown, 0,
                               {VarBind{oid("1.3.6.1.2.1.2.2.1.1.7"), Value::integer(7)}});
        QVERIFY(sent.has_value());
        auto msg = receiver.awaitOne();
        QVERIFY(msg.has_value());
        const auto * trap = std::get_if<TrapPduV1>(&msg->pdu);
        QVERIFY(trap != nullptr);
        QCOMPARE(trap->genericTrap, GenericTrap::LinkDown);
        QCOMPARE(trap->varbinds.size(), 1); // v1 traps get NO sysUpTime/snmpTrapOID prepend
        QCOMPARE(trap->varbinds[0].value.integer(), 7);
    }

    void informAcknowledged() {
        Fixture f;
        Receiver receiver;
        // ack the inform with a noError Response echoing the request-id
        auto ackTask = [](Receiver & r) -> QTask<int> {
            int acked = 0;
            auto d = co_await r.listener.next();
            if (!d)
                co_return acked;
            auto msg = Message::decode(d->data());
            if (msg) {
                Pdu & pdu = std::get<Pdu>(msg->pdu);
                pdu.type = PduType::Response; // same request-id, same bindings
                const auto encoded = msg->encode();
                if (encoded) {
                    r.listener.send(*encoded, {d->senderAddress(), static_cast<quint16>(d->senderPort())});
                    ++acked;
                }
            }
            co_return acked;
        }(receiver);

        auto inform =
            f.agent.sendInform(receiver.target(Version::V2c), oid("1.3.6.1.4.1.4242.0.1"),
                               {VarBind{oid("1.3.6.1.4.1.4242.2.0"), Value::integer(7)}}, QSnmpRetryPolicy{500ms, 0});
        const auto result = waitFor(inform);
        QVERIFY(result.has_value());
        QCOMPARE(waitFor(ackTask), 1);
        QCOMPARE(f.agent.stats().informsSent, quint64(1));
    }

    void informRetransmitsThenTimesOut() {
        Fixture f;
        Receiver receiver; // never answers
        auto inform = f.agent.sendInform(receiver.target(Version::V2c), oid("1.3.6.1.4.1.4242.0.1"), {},
                                         QSnmpRetryPolicy{60ms, 2}); // 3 attempts
        const auto result = waitFor(inform);
        QVERIFY(!result.has_value());
        QCOMPARE(result.error().kind, QSnmpNotifyError::Kind::Transport);
        QVERIFY(result.error().transport.has_value());
        QCOMPARE(result.error().transport->kind, qsnmp::TransportErrorKind::Timeout);
        QCOMPARE(result.error().transport->attempts, 3);
        // all three transmissions reached the receiver
        QTRY_COMPARE(receiver.listener.buffered(), qsizetype(3));
    }

    void informRemoteErrorSurfaces() {
        Fixture f;
        Receiver receiver;
        auto nackTask = [](Receiver & r) -> QTask<bool> {
            auto d = co_await r.listener.next();
            if (!d)
                co_return false;
            auto msg = Message::decode(d->data());
            if (!msg)
                co_return false;
            Pdu & pdu = std::get<Pdu>(msg->pdu);
            pdu.type = PduType::Response;
            pdu.errorStatus = ErrorStatus::TooBig; // a non-noError ack
            const auto encoded = msg->encode();
            if (!encoded)
                co_return false;
            r.listener.send(*encoded, {d->senderAddress(), static_cast<quint16>(d->senderPort())});
            co_return true;
        }(receiver);

        auto inform = f.agent.sendInform(receiver.target(Version::V2c), oid("1.3.6.1.4.1.4242.0.1"), {},
                                         QSnmpRetryPolicy{500ms, 0});
        const auto result = waitFor(inform);
        QVERIFY(waitFor(nackTask));
        QVERIFY(!result.has_value());
        QCOMPARE(result.error().kind, QSnmpNotifyError::Kind::RemoteError);
        QCOMPARE(result.error().remoteStatus, ErrorStatus::TooBig);
    }

    void informToV1TargetRefused() {
        Fixture f;
        auto inform =
            f.agent.sendInform(QSnmpTrapTarget{{QHostAddress(QHostAddress::LocalHost), 9}, "public", Version::V1},
                               oid("1.3.6.1.4.1.4242.0.1"));
        const auto result = waitFor(inform);
        QVERIFY(!result.has_value());
        QCOMPARE(result.error().kind, QSnmpNotifyError::Kind::InvalidArgument);
    }

    // ---- SNMPv3 serving (task #18) -------------------------------
    //
    // A scripted v3 manager built from the codec primitives drives the REAL
    // agent: discovery, time sync, signed/encrypted exchanges, and the
    // security negatives. (The pysnmp version of this matrix lives in
    // tests/interop/.)

private: // helpers, invisible to moc
    static QSnmpAgentConfig v3Config() {
        QSnmpAgentConfig config = Fixture::defaultConfig();
        qsnmp::QSnmpV3AgentUser sha;
        sha.userName = QByteArrayLiteral("u-sha");
        sha.authProtocol = qsnmp::usm::AuthProtocol::Sha1;
        sha.authPassword = QByteArrayLiteral("maplesyrup-auth");
        config.v3Users.append(sha);
        qsnmp::QSnmpV3AgentUser priv = sha;
        priv.userName = QByteArrayLiteral("u-priv");
        priv.privProtocol = qsnmp::usm::PrivProtocol::Aes128;
        priv.privPassword = QByteArrayLiteral("maplesyrup-priv");
        if (qsnmp::crypto::privacyCompiled)
            config.v3Users.append(priv);
        qsnmp::QSnmpV3AgentUser readOnly = sha;
        readOnly.userName = QByteArrayLiteral("u-ro");
        readOnly.allowWrite = false;
        config.v3Users.append(readOnly);
        return config;
    }

    static qsnmp::V3Message v3Probe(qint32 msgId, Pdu pdu) {
        qsnmp::V3Message msg;
        msg.msgId = msgId;
        msg.msgMaxSize = 65507;
        msg.reportable = true;
        msg.securityLevel = qsnmp::SecurityLevel::NoAuthNoPriv;
        msg.scopedPduData = qsnmp::ScopedPdu{QByteArray(), QByteArray(), std::move(pdu)};
        return msg;
    }

    static Pdu getPdu(qint32 requestId, std::initializer_list<const char *> oids = {}) {
        Pdu pdu;
        pdu.type = PduType::GetRequest;
        pdu.requestId = requestId;
        pdu.varbinds = names(oids);
        return pdu;
    }

    // Discovery + time synchronization: returns the agent's engine
    // parameters as a non-authoritative peer learns them.
    struct EngineParams {
        QByteArray engineId;
        qint32 boots = 0;
        qint32 time = 0;
    };

    // The time-sync probe runs at the USER's full security level — an
    // authPriv user's probe must itself be authPriv, or the agent's
    // anti-downgrade rule will (correctly) refuse it.
    std::optional<EngineParams> discoverAndSync(const QSnmpAgent & agent, const QByteArray & userName,
                                                const QByteArray & authKeyOrEmpty, qsnmp::usm::AuthProtocol proto,
                                                qsnmp::usm::PrivProtocol privProto = qsnmp::usm::PrivProtocol::None,
                                                const QByteArray & privPassword = {}) {
        // RFC 3414 §4 step 1: the unauthenticated identity probe.
        const auto probeBytes = v3Probe(1001, getPdu(9001)).encode();
        if (!probeBytes)
            return std::nullopt;
        const auto reportBytes = ScriptedManager::exchangeRaw(agent, *probeBytes, 500ms);
        if (!reportBytes)
            return std::nullopt;
        const auto report = qsnmp::V3Message::decode(*reportBytes);
        if (!report || report->usm.engineId.isEmpty())
            return std::nullopt;
        // ratified rule: the unauthenticated Report must NOT seed boots/time
        if (report->usm.engineBoots != 0 || report->usm.engineTime != 0)
            return std::nullopt;

        EngineParams params{report->usm.engineId, 0, 0};
        if (proto == qsnmp::usm::AuthProtocol::None)
            return params;

        // step 2: authenticated request with zero boots/time earns a SIGNED
        // notInTimeWindows Report carrying the real clock.
        const QByteArray key =
            authKeyOrEmpty.isEmpty()
                ? qsnmp::usm::localizedKeyFromPassword(QByteArrayLiteral("maplesyrup-auth"), params.engineId, proto)
                : authKeyOrEmpty;
        qsnmp::V3Message sync = v3Probe(1002, getPdu(9002));
        sync.securityLevel = privProto == qsnmp::usm::PrivProtocol::None ? qsnmp::SecurityLevel::AuthNoPriv
                                                                         : qsnmp::SecurityLevel::AuthPriv;
        sync.usm.engineId = params.engineId;
        sync.usm.userName = userName;
        sync.scopedPduData = qsnmp::ScopedPdu{params.engineId, QByteArray(), getPdu(9002)};
        if (privProto != qsnmp::usm::PrivProtocol::None) {
            const QByteArray privKey = qsnmp::usm::localizedKeyFromPassword(privPassword, params.engineId, proto);
            quint64 salt = 7;
            if (!qsnmp::usm::encryptInMessage(sync, privKey, privProto, salt).has_value())
                return std::nullopt;
        }
        const auto syncBytes = qsnmp::usm::encodeSigned(std::move(sync), key, proto);
        if (!syncBytes)
            return std::nullopt;
        const auto timeReportBytes = ScriptedManager::exchangeRaw(agent, *syncBytes, 500ms);
        if (!timeReportBytes)
            return std::nullopt;
        if (!qsnmp::usm::verify(*timeReportBytes, key, proto)) // MUST be signed
            return std::nullopt;
        const auto timeReport = qsnmp::V3Message::decode(*timeReportBytes);
        if (!timeReport)
            return std::nullopt;
        params.boots = timeReport->usm.engineBoots;
        params.time = timeReport->usm.engineTime;
        return params;
    }

private slots:
    void v3DiscoveryReportSeedsIdentityOnly() {
        Fixture f(v3Config());
        const auto probeBytes = v3Probe(777, getPdu(1)).encode();
        QVERIFY(probeBytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *probeBytes, 500ms);
        QVERIFY(replyBytes.has_value());
        const auto report = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(report.has_value());
        QCOMPARE(report->msgId, 777); // msgID echoed for correlation
        QCOMPARE(report->securityLevel, qsnmp::SecurityLevel::NoAuthNoPriv);
        QCOMPARE(report->usm.engineId, f.agent.engineIdentity()->engineId());
        QCOMPARE(report->usm.engineBoots, 0); // never seeded unauthenticated
        QCOMPARE(report->usm.engineTime, 0);
        const qsnmp::ScopedPdu * scoped = report->scopedPdu();
        QVERIFY(scoped != nullptr);
        QCOMPARE(scoped->pdu.type, PduType::Report);
        QCOMPARE(scoped->pdu.varbinds[0].oid, qsnmp::usm::usmStatsOid(qsnmp::usm::UsmStat::UnknownEngineIds));
        QCOMPARE(f.agent.stats().usmStat(qsnmp::usm::UsmStat::UnknownEngineIds), 1U);
    }

    void v3AuthNoPrivServesSigned() {
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-sha", {}, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(params.has_value());
        QVERIFY(params->boots > 0); // a real boots counter arrived, signed

        const QByteArray key = qsnmp::usm::localizedKeyFromPassword(QByteArrayLiteral("maplesyrup-auth"),
                                                                    params->engineId, qsnmp::usm::AuthProtocol::Sha1);
        qsnmp::V3Message get = v3Probe(1003, getPdu(9003, {"1.3.6.1.2.1.1.1.0"}));
        get.securityLevel = qsnmp::SecurityLevel::AuthNoPriv;
        get.usm.engineId = params->engineId;
        get.usm.engineBoots = params->boots;
        get.usm.engineTime = params->time;
        get.usm.userName = QByteArrayLiteral("u-sha");
        get.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), getPdu(9003, {"1.3.6.1.2.1.1.1.0"})};
        const auto bytes = qsnmp::usm::encodeSigned(std::move(get), key, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 500ms);
        QVERIFY(replyBytes.has_value());
        // the agent's response must verify under the same key...
        QVERIFY(qsnmp::usm::verify(*replyBytes, key, qsnmp::usm::AuthProtocol::Sha1).has_value());
        const auto reply = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(reply.has_value());
        QCOMPARE(reply->msgId, 1003);
        const qsnmp::ScopedPdu * scoped = reply->scopedPdu();
        QVERIFY(scoped != nullptr);
        QCOMPARE(scoped->pdu.type, PduType::Response);
        QCOMPARE(scoped->pdu.requestId, 9003);
        QCOMPARE(scoped->pdu.errorStatus, ErrorStatus::NoError);
        QCOMPARE(scoped->pdu.varbinds[0].value.octetString(), QByteArrayLiteral("qsnmp test agent"));
    }

    void v3AuthPrivRoundTrip() {
        if (!qsnmp::crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-priv", {}, qsnmp::usm::AuthProtocol::Sha1,
                                            qsnmp::usm::PrivProtocol::Aes128, QByteArrayLiteral("maplesyrup-priv"));
        QVERIFY(params.has_value());
        const QByteArray authKey = qsnmp::usm::localizedKeyFromPassword(
            QByteArrayLiteral("maplesyrup-auth"), params->engineId, qsnmp::usm::AuthProtocol::Sha1);
        const QByteArray privKey = qsnmp::usm::localizedKeyFromPassword(
            QByteArrayLiteral("maplesyrup-priv"), params->engineId, qsnmp::usm::AuthProtocol::Sha1);

        qsnmp::V3Message get = v3Probe(1004, getPdu(9004, {"1.3.6.1.4.1.4242.2.0"}));
        get.securityLevel = qsnmp::SecurityLevel::AuthPriv;
        get.usm.engineId = params->engineId;
        get.usm.engineBoots = params->boots;
        get.usm.engineTime = params->time;
        get.usm.userName = QByteArrayLiteral("u-priv");
        get.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), getPdu(9004, {"1.3.6.1.4.1.4242.2.0"})};
        quint64 salt = 42;
        QVERIFY(qsnmp::usm::encryptInMessage(get, privKey, qsnmp::usm::PrivProtocol::Aes128, salt).has_value());
        const auto bytes = qsnmp::usm::encodeSigned(std::move(get), authKey, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 500ms);
        QVERIFY(replyBytes.has_value());
        QVERIFY(qsnmp::usm::verify(*replyBytes, authKey, qsnmp::usm::AuthProtocol::Sha1).has_value());
        auto reply = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(reply.has_value());
        QVERIFY(reply->isEncrypted()); // the agent answered encrypted, as it must
        QVERIFY(qsnmp::usm::decryptInMessage(*reply, privKey, qsnmp::usm::PrivProtocol::Aes128).has_value());
        const qsnmp::ScopedPdu * scoped = reply->scopedPdu();
        QVERIFY(scoped != nullptr);
        QCOMPARE(scoped->pdu.requestId, 9004);
        QCOMPARE(scoped->pdu.varbinds[0].value.integer(), 7);
    }

    void v3WrongKeyNeverAccepted() {
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-sha", {}, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(params.has_value());
        const QByteArray wrongKey = qsnmp::usm::localizedKeyFromPassword(
            QByteArrayLiteral("WRONG-password"), params->engineId, qsnmp::usm::AuthProtocol::Sha1);
        qsnmp::V3Message get = v3Probe(1005, getPdu(9005, {"1.3.6.1.2.1.1.1.0"}));
        get.securityLevel = qsnmp::SecurityLevel::AuthNoPriv;
        get.usm.engineId = params->engineId;
        get.usm.engineBoots = params->boots;
        get.usm.engineTime = params->time;
        get.usm.userName = QByteArrayLiteral("u-sha");
        get.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), getPdu(9005, {"1.3.6.1.2.1.1.1.0"})};
        const auto bytes = qsnmp::usm::encodeSigned(std::move(get), wrongKey, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 300ms);
        // the answer, if any, must be a wrongDigests REPORT — never a Response
        if (replyBytes.has_value()) {
            const auto reply = qsnmp::V3Message::decode(*replyBytes);
            QVERIFY(reply.has_value());
            const qsnmp::ScopedPdu * scoped = reply->scopedPdu();
            QVERIFY(scoped != nullptr);
            QCOMPARE(scoped->pdu.type, PduType::Report);
            QCOMPARE(scoped->pdu.varbinds[0].oid, qsnmp::usm::usmStatsOid(qsnmp::usm::UsmStat::WrongDigests));
        }
        QCOMPARE(f.agent.stats().usmStat(qsnmp::usm::UsmStat::WrongDigests), 1U);
    }

    void v3UnknownUserGetsReport() {
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-sha", {}, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(params.has_value());
        qsnmp::V3Message get = v3Probe(1006, getPdu(9006));
        get.usm.engineId = params->engineId;
        get.usm.userName = QByteArrayLiteral("nobody");
        get.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), getPdu(9006)};
        const auto bytes = get.encode();
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 500ms);
        QVERIFY(replyBytes.has_value());
        const auto reply = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(reply.has_value());
        QCOMPARE(reply->scopedPdu()->pdu.varbinds[0].oid,
                 qsnmp::usm::usmStatsOid(qsnmp::usm::UsmStat::UnknownUserNames));
    }

    void v3DowngradeToNoAuthRefused() { // the VACM-less anti-downgrade rule
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-sha", {}, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(params.has_value());
        qsnmp::V3Message get = v3Probe(1007, getPdu(9007, {"1.3.6.1.2.1.1.1.0"}));
        get.usm.engineId = params->engineId;
        get.usm.userName = QByteArrayLiteral("u-sha"); // auth user, NO auth flags
        get.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), getPdu(9007, {"1.3.6.1.2.1.1.1.0"})};
        const auto bytes = get.encode();
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 500ms);
        QVERIFY(replyBytes.has_value());
        const auto reply = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(reply.has_value());
        QCOMPARE(reply->scopedPdu()->pdu.type, PduType::Report); // refused, not served
        QCOMPARE(reply->scopedPdu()->pdu.varbinds[0].oid,
                 qsnmp::usm::usmStatsOid(qsnmp::usm::UsmStat::UnsupportedSecLevels));
        QCOMPARE(f.agent.stats().usmStat(qsnmp::usm::UsmStat::UnsupportedSecLevels), 1U);
    }

    void v3ReadOnlyUserCannotSet() {
        Fixture f(v3Config());
        const auto params = discoverAndSync(f.agent, "u-ro", {}, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(params.has_value());
        const QByteArray key = qsnmp::usm::localizedKeyFromPassword(QByteArrayLiteral("maplesyrup-auth"),
                                                                    params->engineId, qsnmp::usm::AuthProtocol::Sha1);
        Pdu set;
        set.type = PduType::SetRequest;
        set.requestId = 9008;
        set.varbinds = {VarBind{oid("1.3.6.1.4.1.4242.2.0"), Value::integer(1)}};
        qsnmp::V3Message msg = v3Probe(1008, set);
        msg.securityLevel = qsnmp::SecurityLevel::AuthNoPriv;
        msg.usm.engineId = params->engineId;
        msg.usm.engineBoots = params->boots;
        msg.usm.engineTime = params->time;
        msg.usm.userName = QByteArrayLiteral("u-ro");
        msg.scopedPduData = qsnmp::ScopedPdu{params->engineId, QByteArray(), std::move(set)};
        const auto bytes = qsnmp::usm::encodeSigned(std::move(msg), key, qsnmp::usm::AuthProtocol::Sha1);
        QVERIFY(bytes.has_value());
        const auto replyBytes = ScriptedManager::exchangeRaw(f.agent, *bytes, 500ms);
        QVERIFY(replyBytes.has_value());
        const auto reply = qsnmp::V3Message::decode(*replyBytes);
        QVERIFY(reply.has_value());
        QCOMPARE(reply->scopedPdu()->pdu.type, PduType::Response);
        QCOMPARE(reply->scopedPdu()->pdu.errorStatus, ErrorStatus::NoAccess); // §4.2.5 rule 1
        QCOMPARE(f.agent.mib().staticValue(oid("1.3.6.1.4.1.4242.2.0"))->integer(), 7);
    }

    void v3AndCommunityCoexist() {
        Fixture f(v3Config());
        // the community path is unaffected by configured v3 users
        auto resp =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.1.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
    }

    // ---- lifecycle -----------------------------------------------

    void stopSettlesAndRestarts() {
        Fixture f;
        QVERIFY(f.agent.isRunning());
        f.agent.stop();
        QTRY_VERIFY(!f.agent.isRunning());
        // restart on the same port and serve again
        const quint16 port = f.agent.localPort();
        QVERIFY(f.agent.start().has_value());
        QCOMPARE(f.agent.localPort(), port);
        auto resp =
            f.manager.exchange(f.agent, makeRequest(PduType::GetRequest, Version::V2c, names({"1.3.6.1.2.1.1.1.0"})));
        QVERIFY(resp.has_value());
        QCOMPARE(pduOf(*resp).errorStatus, ErrorStatus::NoError);
    }
};

QTEST_GUILESS_MAIN(TestAgent)
#include "test_agent.moc"
