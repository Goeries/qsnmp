// Interop decode-validation (task #7, compliance.md Appendix B): every
// message qsnmp encodes must decode cleanly in an independent stack
// (pysnmp/pyasn1) and re-encode to the identical bytes.
//
// Test data avoids Integer32 values at -2^(8k-1) boundaries, where pyasn1
// 0.6.3 re-encodes non-minimally (compliance.md Appendix A.3) — byte
// equality stays assertable everywhere else.
#include "fixture.hpp"

#include <QtTest/QtTest>
#include <qsnmp/message.hpp>

using namespace qsnmp;
using qsnmp_interop::BerValidator;

Q_DECLARE_METATYPE(qsnmp::Message)

namespace {

Message makeV2c(PduType type, QList<VarBind> vbs, qint32 requestId = 0x1234) {
    Pdu pdu;
    pdu.type = type;
    pdu.requestId = requestId;
    pdu.varbinds = std::move(vbs);
    Message msg;
    msg.version = Version::V2c;
    msg.community = QByteArrayLiteral("public");
    msg.pdu = std::move(pdu);
    return msg;
}

Oid oid(const char * dotted) {
    auto parsed = Oid::fromString(std::string_view(dotted));
    Q_ASSERT(parsed);
    return *parsed;
}

} // namespace

class TestInteropCodec : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        if (!qsnmp_interop::pythonUsable())
            QSKIP("no python with pysnmp/pyasn1 available (set QSNMP_INTEROP_PYTHON)");
        QVERIFY2(m_validator.start(), "validate_ber.py did not become ready");
    }

    void roundTrip_data() {
        QTest::addColumn<Message>("message");

        const Oid sysDescr0 = oid("1.3.6.1.2.1.1.1.0");
        const Oid testArc = oid("1.3.6.1.4.1.99999.1.1.0");

        QTest::newRow("v2c-get") << makeV2c(PduType::GetRequest, {{sysDescr0, Value::null()}});
        QTest::newRow("v2c-getnext") << makeV2c(PduType::GetNextRequest, {{sysDescr0, Value::null()}});
        QTest::newRow("v2c-set-string") << makeV2c(PduType::SetRequest,
                                                   {{testArc, Value::octetString(QByteArrayLiteral("hello"))}});
        QTest::newRow("v2c-empty-varbinds") << makeV2c(PduType::GetRequest, {});

        // Response exercising every ObjectSyntax alternative (boundary-safe
        // values only; see file header).
        QTest::newRow("v2c-response-alltypes")
            << makeV2c(PduType::Response,
                       {
                           {oid("1.3.6.1.2.1.1.3.0"), Value::timeTicks(123456789)},
                           {oid("1.3.6.1.2.1.2.2.1.10.1"), Value::counter32(4294967295U)},
                           {oid("1.3.6.1.2.1.31.1.1.1.6.1"), Value::counter64(18446744073709551615ULL)},
                           {oid("1.3.6.1.2.1.4.20.1.1.1"), Value::ipAddress(QHostAddress(QStringLiteral("192.0.2.1")))},
                           {oid("1.3.6.1.2.1.1.7.0"), Value::integer(-12345)},
                           {oid("1.3.6.1.2.1.1.2.0"), Value::oid(oid("1.3.6.1.4.1.99999.1"))},
                           {oid("1.3.6.1.2.1.1.6.0"), Value::gauge32(1000000)},
                           {oid("1.3.6.1.2.1.1.8.0"), Value::unsigned32(7)},
                           {testArc, Value::opaque(QByteArrayLiteral("\x9f\x78\x04\x42\x28\x00\x00\x00"))},
                           {oid("1.3.6.1.2.1.1.4.0"), Value::octetString(QByteArrayLiteral(""))},
                       });

        QTest::newRow("v2c-response-exceptions")
            << makeV2c(PduType::Response, {{oid("1.3.6.1.4.1.99999.2.1.0"), Value::noSuchObject()},
                                           {oid("1.3.6.1.4.1.99999.2.2.0"), Value::noSuchInstance()},
                                           {oid("1.3.6.1.4.1.99999.2.3.0"), Value::endOfMibView()}});

        Message bulk =
            makeV2c(PduType::GetBulkRequest,
                    {{oid("1.3.6.1.2.1.1"), Value::null()}, {oid("1.3.6.1.2.1.2"), Value::null()}}, 0x07654321);
        std::get<Pdu>(bulk.pdu).nonRepeaters = 1;
        std::get<Pdu>(bulk.pdu).maxRepetitions = 10;
        QTest::newRow("v2c-getbulk") << bulk;

        Message inform =
            makeV2c(PduType::InformRequest, {{oid("1.3.6.1.2.1.1.3.0"), Value::timeTicks(42)},
                                             {oid("1.3.6.1.6.3.1.1.4.1.0"), Value::oid(oid("1.3.6.1.6.3.1.1.5.1"))}});
        QTest::newRow("v2c-inform") << inform;

        Message trap2 =
            makeV2c(PduType::TrapV2, {{oid("1.3.6.1.2.1.1.3.0"), Value::timeTicks(42)},
                                      {oid("1.3.6.1.6.3.1.1.4.1.0"), Value::oid(oid("1.3.6.1.6.3.1.1.5.4"))}});
        QTest::newRow("v2c-trap") << trap2;

        Message report = makeV2c(PduType::Report, {{oid("1.3.6.1.6.3.15.1.1.4.0"), Value::counter32(3)}});
        QTest::newRow("v2c-report") << report;

        // Response with non-zero error-status/index (legacy + v2c codes).
        Message err = makeV2c(PduType::Response, {{sysDescr0, Value::null()}});
        std::get<Pdu>(err.pdu).errorStatus = ErrorStatus::NoSuchName;
        std::get<Pdu>(err.pdu).errorIndex = 1;
        QTest::newRow("v2c-response-nosuchname") << err;

        // --- SNMPv1 ---
        Message v1get = makeV2c(PduType::GetRequest, {{sysDescr0, Value::null()}});
        v1get.version = Version::V1;
        QTest::newRow("v1-get") << v1get;

        Message v1resp =
            makeV2c(PduType::Response,
                    {{sysDescr0, Value::octetString(QByteArrayLiteral("qsnmp"))},
                     {oid("1.3.6.1.2.1.4.20.1.1.1"), Value::ipAddress(QHostAddress(QStringLiteral("10.0.0.1")))}});
        v1resp.version = Version::V1;
        QTest::newRow("v1-response") << v1resp;

        TrapPduV1 trap;
        trap.enterprise = oid("1.3.6.1.4.1.42");
        trap.agentAddr = QHostAddress(QStringLiteral("192.0.2.1"));
        trap.genericTrap = GenericTrap::EnterpriseSpecific;
        trap.specificTrap = 17;
        trap.timeStamp = 123456;
        trap.varbinds = {{oid("1.3.6.1.4.1.42.1.0"), Value::integer(7)}};
        Message v1trap;
        v1trap.version = Version::V1;
        v1trap.community = QByteArrayLiteral("public");
        v1trap.pdu = trap;
        QTest::newRow("v1-trap") << v1trap;

        Message longCommunity = makeV2c(PduType::GetRequest, {{sysDescr0, Value::null()}});
        longCommunity.community = QByteArray(255, 'c');
        QTest::newRow("v2c-long-community") << longCommunity;
    }

    void roundTrip() {
        QFETCH(Message, message);

        const auto encoded = message.encode();
        QVERIFY2(encoded.has_value(), "qsnmp encode failed");

        const QByteArray reply = m_validator.validate(*encoded);
        QVERIFY2(reply.startsWith("OK "),
                 qPrintable(QStringLiteral("pysnmp/pyasn1 rejected qsnmp bytes: %1 / stderr: %2")
                                .arg(QString::fromUtf8(reply), m_validator.stderrText())));

        const QByteArray reencoded = QByteArray::fromHex(reply.mid(3));
        QCOMPARE(reencoded.toHex(), encoded->toHex());

        // and qsnmp must accept its own bytes back (decode round-trip)
        const auto decoded = Message::decode(*encoded);
        QVERIFY2(decoded.has_value(), "qsnmp decode of own encoding failed");
        QCOMPARE(*decoded, message);
    }

private:
    BerValidator m_validator;
};

QTEST_GUILESS_MAIN(TestInteropCodec)
#include "test_interop_codec.moc"
