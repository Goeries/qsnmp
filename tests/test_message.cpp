// Tests for the public message layer: Oid, Value (incl. the canonical
// JSON projection and the SNMPv2-TC helpers), Pdu/TrapPduV1, Message.
//
// The wire KATs are re-checked here through the Qt-facing API to prove the
// two layers agree byte-for-byte; ownership tests prove the public API never
// references the datagram buffer after decode() returns.
#include <QtTest/QtTest>

#include <qsnmp/message.hpp>
#include <qsnmp/textualconventions.hpp>

using namespace qsnmp;

namespace {

QByteArray hexToBytes(const char * hex) {
    return QByteArray::fromHex(hex);
}

Message decodeOrFail(const QByteArray & datagram) {
    auto m = Message::decode(datagram);
    if (!m)
        qFatal("decode failed: %s", qPrintable(m.error().text()));
    return std::move(*m);
}

} // namespace

Q_DECLARE_METATYPE(qsnmp::Message)

class TestMessage : public QObject {
    Q_OBJECT

private slots:
    // ---- Oid -------------------------------------------------------------- //

    void oidParseAndFormat() {
        const auto oid = Oid::fromString("1.3.6.1.2.1.1.1.0");
        QVERIFY(oid.has_value());
        QCOMPARE(oid->toString(), QStringLiteral("1.3.6.1.2.1.1.1.0"));
        QCOMPARE(oid->size(), 9);
        QCOMPARE((*oid)[8], quint64{0});
        QVERIFY(oid->isValid());

        // QString overload
        QCOMPARE(Oid::fromString(QStringLiteral("1.3"))->toString(), QStringLiteral("1.3"));

        // fromString is STRICT: structurally invalid OIDs are refused, so
        // consumers never need to double-check isValid().
        QVERIFY(!Oid::fromString("1").has_value());      // 1 arc
        QVERIFY(!Oid::fromString("3.1").has_value());    // first arc > 2
        QVERIFY(!Oid::fromString("1.40.1").has_value()); // second arc >= 40 with first < 2
        QVERIFY(Oid::fromString("2.40.1").has_value());  // ...but legal when first == 2

        // prefix() is the relaxed subtree-prefix parse (walk roots, GetNext
        // cursors, MIB registration roots).
        QVERIFY(Oid::prefix("1").has_value());
        QVERIFY(!Oid::prefix("1")->isValid()); // a position, not an object name
        QCOMPARE(Oid::prefix(QStringLiteral("1.3"))->toString(), QStringLiteral("1.3"));
        QVERIFY(!Oid::prefix("").has_value());
        QVERIFY(!Oid::prefix("1..3").has_value());

        // 64-bit arc boundary: max fits, one more digit overflows.
        QVERIFY(Oid::fromString("1.3.18446744073709551615").has_value());
        QVERIFY(!Oid::fromString("1.3.18446744073709551616").has_value());

        for (const char * bad : {"", ".", "1.", ".1", "1..3", "1.3.a", "1,3", " 1.3"})
            QVERIFY2(!Oid::fromString(bad).has_value(), bad);
    }

    void oidOrderingIsLexicographic() {
        // RFC 3416 §4.2.2.1 MIB order: shorter prefix sorts before its children.
        const Oid a{1, 3, 6, 1};
        const Oid b{1, 3, 6, 1, 0};
        const Oid c{1, 3, 6, 2};
        QVERIFY(a < b);
        QVERIFY(b < c);
        QVERIFY(a < c);
        QVERIFY(Oid{} < a);
        // Large arcs do not wrap into negative comparisons.
        QVERIFY((Oid{1, 3, 4294967296ULL}) < (Oid{1, 3, 9223372036854775808ULL}));
    }

    void oidPrefixAndTreeOps() {
        const Oid sysDescr{1, 3, 6, 1, 2, 1, 1, 1, 0};
        const Oid system{1, 3, 6, 1, 2, 1, 1};
        QVERIFY(sysDescr.startsWith(system));
        QVERIFY(sysDescr.startsWith(sysDescr));
        QVERIFY(!system.startsWith(sysDescr));
        QVERIFY(sysDescr.startsWith(Oid{})); // empty prefix matches everything
        QVERIFY(!sysDescr.startsWith(Oid{1, 4}));

        QCOMPARE(system.appended(1).appended(0), sysDescr.parent().appended(0));
        QCOMPARE(sysDescr.parent(), Oid({1, 3, 6, 1, 2, 1, 1, 1}));

        QCOMPARE(qHash(sysDescr), qHash(Oid{1, 3, 6, 1, 2, 1, 1, 1, 0}));
    }

    // ---- Value ------------------------------------------------------------- //

    void valueTypesAndAccessors() {
        QCOMPARE(Value().type(), Value::Type::Null);
        QVERIFY(Value().isNull());

        const auto i = Value::integer(-42);
        QCOMPARE(i.integer().value(), -42);
        QVERIFY(!i.counter32().has_value()); // type-checked access
        QVERIFY(!i.isException());

        QCOMPARE(Value::counter64(18446744073709551615ULL).counter64().value(), 18446744073709551615ULL);
        QCOMPARE(Value::octetString(QStringLiteral("hi")).octetString().value(), QByteArray("hi"));
        QCOMPARE(Value::oid(Oid{1, 3, 6}).oid()->toString(), QStringLiteral("1.3.6"));
        QCOMPARE(Value::ipAddress(QHostAddress(QStringLiteral("192.0.2.1"))).ipAddress()->toString(),
                 QStringLiteral("192.0.2.1"));
        QCOMPARE(Value::unsigned32(7).type(), Value::Type::Gauge32); // shared tag
        QVERIFY(Value::noSuchObject().isException());
        QVERIFY(Value::endOfMibView().isException());

        // Distinct types with identical payloads are not equal.
        QVERIFY(Value::counter32(1) != Value::gauge32(1));
        QVERIFY(Value::octetString(QByteArray("x")) != Value::opaque(QByteArray("x")));
        QCOMPARE(Value::timeTicks(5), Value::timeTicks(5));
    }

    void valueToString() {
        QCOMPARE(Value().toString(), QStringLiteral("null"));
        QCOMPARE(Value::integer(-7).toString(), QStringLiteral("-7"));
        QCOMPARE(Value::octetString(QStringLiteral("eth0")).toString(), QStringLiteral("eth0"));
        QCOMPARE(Value::octetString(QByteArray("\x01\x02", 2)).toString(), QStringLiteral("0x0102"));
        QCOMPARE(Value::opaque(QByteArray("\x9f\x78", 2)).toString(), QStringLiteral("0x9f78"));
        QCOMPARE(Value::noSuchInstance().toString(), QStringLiteral("noSuchInstance"));
    }

    void valueToJson() {
        const auto json = [](const QJsonValue & v) { return std::optional<QJsonValue>(v); };

        QCOMPARE(Value::integer(-42).toJson(), json(-42));
        QCOMPARE(Value::counter32(4294967295U).toJson(), json(qint64(4294967295)));
        QCOMPARE(Value::gauge32(7).toJson(), json(7));
        QCOMPARE(Value::timeTicks(8675309).toJson(), json(8675309)); // raw centiseconds

        // Counter64 is qint64-exact in Qt JSON, not double: 2^53 + 1 survives.
        QCOMPARE(Value::counter64((1ULL << 53) + 1).toJson(), json(qint64((1ULL << 53) + 1)));
        QCOMPARE(Value::counter64(9223372036854775807ULL).toJson(), json(qint64(9223372036854775807LL)));
        // Above 2^63-1 (half-wrapped counters): decimal string, the documented edge.
        QCOMPARE(Value::counter64(9223372036854775808ULL).toJson(), json(QStringLiteral("9223372036854775808")));
        QCOMPARE(Value::counter64(18446744073709551615ULL).toJson(), json(QStringLiteral("18446744073709551615")));

        // OctetString: UTF-8 when valid — else colon-hex.
        QCOMPARE(Value::octetString(QStringLiteral("héllo")).toJson(), json(QStringLiteral("héllo")));
        QCOMPARE(Value::octetString(QByteArray()).toJson(), json(QString()));
        QCOMPARE(Value::octetString(QByteArray("\xaa\xbb\x0c", 3)).toJson(), json(QStringLiteral("aa:bb:0c")));
        // Opaque: always colon-hex, even when printable.
        QCOMPARE(Value::opaque(QByteArrayLiteral("AB")).toJson(), json(QStringLiteral("41:42")));

        QCOMPARE(Value::oid(Oid{1, 3, 6, 1, 2, 1, 1, 1, 0}).toJson(), json(QStringLiteral("1.3.6.1.2.1.1.1.0")));
        QCOMPARE(Value::ipAddress(QHostAddress(QStringLiteral("192.0.2.1"))).toJson(),
                 json(QStringLiteral("192.0.2.1")));

        // Null and the v2c exceptions are a missing datum, not JSON null.
        QCOMPARE(Value::null().toJson(), std::optional<QJsonValue>{});
        QCOMPARE(Value::noSuchObject().toJson(), std::optional<QJsonValue>{});
        QCOMPARE(Value::noSuchInstance().toJson(), std::optional<QJsonValue>{});
        QCOMPARE(Value::endOfMibView().toJson(), std::optional<QJsonValue>{});
    }

    // ---- SNMPv2-TC helpers (RFC 2579) --------------------------------------- //

    void tcTruthValue() {
        QCOMPARE(tc::truthValue(Value::integer(1)), std::optional<bool>(true));
        QCOMPARE(tc::truthValue(Value::integer(2)), std::optional<bool>(false));
        // Out-of-range integers and wrong types are missing data, not false.
        QCOMPARE(tc::truthValue(Value::integer(0)), std::nullopt);
        QCOMPARE(tc::truthValue(Value::integer(3)), std::nullopt);
        QCOMPARE(tc::truthValue(Value::octetString(QStringLiteral("1"))), std::nullopt);
        QCOMPARE(tc::truthValue(Value::gauge32(1)), std::nullopt);
    }

    void tcMacAddress() {
        const QByteArray mac("\x00\x1a\x2b\x3c\x4d\x5e", 6);
        QCOMPARE(tc::macAddress(Value::octetString(mac)), std::optional<QString>(QStringLiteral("00:1a:2b:3c:4d:5e")));
        QCOMPARE(tc::macAddress(Value::octetString(mac.left(5))), std::nullopt); // wrong length
        QCOMPARE(tc::macAddress(Value::octetString(mac + '\x00')), std::nullopt);
        QCOMPARE(tc::macAddress(Value::opaque(mac)), std::nullopt); // MacAddress is OCTET STRING
        QCOMPARE(tc::macAddress(Value::integer(6)), std::nullopt);
    }

    void tcDateAndTime() {
        // 2026-08-04 13:45:30.5 — 8-octet form: local time, zone unspecified.
        const QByteArray base("\x07\xea\x08\x04\x0d\x2d\x1e\x05", 8);
        const auto local = tc::dateAndTime(Value::octetString(base));
        QVERIFY(local.has_value());
        QCOMPARE(local->date(), QDate(2026, 8, 4));
        QCOMPARE(local->time(), QTime(13, 45, 30, 500));
        QCOMPARE(local->timeSpec(), Qt::LocalTime);

        // 11-octet form carries a UTC offset ("+02:00") — the offset and
        // the instant survive (13:45:30.5+02:00 == 11:45:30.5Z).
        const auto offset = tc::dateAndTime(Value::octetString(base + QByteArray("+\x02\x00", 3)));
        QVERIFY(offset.has_value());
        QCOMPARE(offset->offsetFromUtc(), 7200);
        QCOMPARE(offset->time(), QTime(13, 45, 30, 500));
        QCOMPARE(*offset, QDateTime(QDate(2026, 8, 4), QTime(11, 45, 30, 500), QTimeZone::utc()));
        const auto negative = tc::dateAndTime(Value::octetString(base + QByteArray("-\x0b\x1e", 3)));
        QVERIFY(negative.has_value());
        QCOMPARE(negative->offsetFromUtc(), -(11 * 3600 + 30 * 60));

        // The leap second (seconds = 60) normalizes to the following :00.
        const QByteArray leap("\x07\xe9\x0c\x1f\x17\x3b\x3c\x00", 8);
        const auto normalized = tc::dateAndTime(Value::octetString(leap));
        QVERIFY(normalized.has_value());
        QCOMPARE(*normalized, QDateTime(QDate(2026, 1, 1), QTime(0, 0)));

        // Range and shape violations are missing data.
        QByteArray bad = base;
        bad[2] = '\x0d'; // month 13
        QCOMPARE(tc::dateAndTime(Value::octetString(bad)), std::nullopt);
        bad = base;
        bad[3] = '\x00'; // day 0
        QCOMPARE(tc::dateAndTime(Value::octetString(bad)), std::nullopt);
        bad = base;
        bad[2] = '\x02';
        bad[3] = '\x1e'; // February 30th: fields in range, date invalid
        QCOMPARE(tc::dateAndTime(Value::octetString(bad)), std::nullopt);
        QCOMPARE(tc::dateAndTime(Value::octetString(base.left(7))), std::nullopt);  // 7 octets
        QCOMPARE(tc::dateAndTime(Value::octetString(base + '\x00')), std::nullopt); // 9 octets
        QCOMPARE(tc::dateAndTime(Value::octetString(base + QByteArray("x\x02\x00", 3))),
                 std::nullopt); // direction must be +/-
        QCOMPARE(tc::dateAndTime(Value::octetString(base + QByteArray("+\x0e\x00", 3))),
                 std::nullopt); // offset hours > 13
        QCOMPARE(tc::dateAndTime(Value::opaque(base)), std::nullopt);
    }

    void tcColonHex() {
        // Forced hex — even for valid UTF-8 (unlike Value::toJson's default).
        QCOMPARE(tc::colonHex(Value::octetString(QByteArrayLiteral("AB"))),
                 std::optional<QString>(QStringLiteral("41:42")));
        QCOMPARE(tc::colonHex(Value::opaque(QByteArray("\x9f\x78", 2))),
                 std::optional<QString>(QStringLiteral("9f:78")));
        QCOMPARE(tc::colonHex(Value::octetString(QByteArray())), std::optional<QString>(QString()));
        QCOMPARE(tc::colonHex(Value::integer(7)), std::nullopt);
    }

    // ---- Message round-trips against the wire KATs ---------------------------- //

    void encodeMatchesKnownAnswer() {
        Message msg;
        msg.version = Version::V2c;
        msg.community = "public";
        msg.pdu = Pdu{.type = PduType::GetRequest,
                      .requestId = 0x1234,
                      .varbinds = {VarBind{*Oid::fromString("1.3.6.1.2.1.1.1.0"), Value()}}};
        auto encoded = msg.encode();
        QVERIFY2(encoded.has_value(), qPrintable(encoded ? QString() : encoded.error().text()));
        QCOMPARE(encoded->toHex(),
                 QByteArray("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500"));
    }

    void decodeV1Trap() {
        const auto m = decodeOrFail(hexToBytes("303702010004067075626c6963a42a06062b060104012a4004c0000201020106"
                                               "020111430301e240300f300d06082b060104012a0100020107"));
        QCOMPARE(m.version, Version::V1);
        QCOMPARE(m.community, QByteArray("public"));
        QCOMPARE(m.pduType(), PduType::TrapV1);
        QVERIFY(!m.requestId().has_value());
        const auto & trap = std::get<TrapPduV1>(m.pdu);
        QCOMPARE(trap.enterprise.toString(), QStringLiteral("1.3.6.1.4.1.42"));
        QCOMPARE(trap.agentAddr, QHostAddress(QStringLiteral("192.0.2.1")));
        QCOMPARE(trap.genericTrap, GenericTrap::EnterpriseSpecific);
        QCOMPARE(trap.specificTrap, 17);
        QCOMPARE(trap.timeStamp, 123456U);
        QCOMPARE(trap.varbinds.size(), 1);
        QCOMPARE(trap.varbinds[0].value, Value::integer(7));
        QVERIFY(!m.validate().has_value()); // semantically compliant

        // Round back to identical bytes.
        auto encoded = m.encode();
        QVERIFY(encoded.has_value());
        QCOMPARE(*encoded, hexToBytes("303702010004067075626c6963a42a06062b060104012a4004c0000201020106"
                                      "020111430301e240300f300d06082b060104012a0100020107"));
    }

    void decodeGetBulk() {
        const auto m = decodeOrFail(hexToBytes("303602010104067075626c6963a52902040765432102010102010a301b300c06"
                                               "082b060102010101000500300b06072b0601020102020500"));
        QCOMPARE(m.pduType(), PduType::GetBulkRequest);
        QCOMPARE(m.requestId().value(), 0x07654321);
        const auto & pdu = std::get<Pdu>(m.pdu);
        QCOMPARE(pdu.nonRepeaters, 1);
        QCOMPARE(pdu.maxRepetitions, 10);
        QCOMPARE(pdu.varbinds.size(), 2);
        auto encoded = m.encode();
        QVERIFY(encoded.has_value());
        QCOMPARE(encoded->toHex(), QByteArray("303602010104067075626c6963a52902040765432102010102010a301b300c06"
                                              "082b060102010101000500300b06072b0601020102020500"));
    }

    void decodeAllApplicationTypes() {
        const auto m = decodeOrFail(hexToBytes(
            "3081ae02010104067075626c6963a281a0020163020100020100308194300f06082b06010201010300430301e2403013060a2b"
            "060102010202010a01410500ffffffff3012060a2b06010201020201050142043b9aca003012060a2b06010201041401010140"
            "04c0a80101301306082b060104012a020044079f780442280000301706082b06010201010100040b4c696e75782071736e6d70"
            "301606082b06010201010200060a2b06010401bf0803020a"));
        const auto & vbs = std::get<Pdu>(m.pdu).varbinds;
        QCOMPARE(vbs.size(), 7);
        QCOMPARE(vbs[0].value, Value::timeTicks(123456));
        QCOMPARE(vbs[1].value, Value::counter32(4294967295U));
        QCOMPARE(vbs[2].value, Value::gauge32(1000000000));
        QCOMPARE(vbs[3].value, Value::ipAddress(QHostAddress(QStringLiteral("192.168.1.1"))));
        QCOMPARE(vbs[4].value.type(), Value::Type::Opaque);
        QCOMPARE(vbs[5].value, Value::octetString(QStringLiteral("Linux qsnmp")));
        QCOMPARE(vbs[6].value, Value::oid(*Oid::fromString("1.3.6.1.4.1.8072.3.2.10")));
        QCOMPARE(vbs[5].oid, (Oid{1, 3, 6, 1, 2, 1, 1, 1, 0}));
    }

    void publicApiOwnsItsData() {
        // The deep-copy boundary promise: decode(), then free the buffer.
        QByteArray buffer = hexToBytes("304f02010104067075626c6963a242020212340201000201003036301806"
                                       "0b2b060102011f0101010601460900ffffffffffffffff300c06082b0601"
                                       "02010109008000300c06082b060102010108008200");
        auto m = Message::decode(buffer);
        QVERIFY(m.has_value());
        buffer.fill('\xaa');
        buffer.clear();
        buffer.squeeze(); // actually release the allocation

        QCOMPARE(m->community, QByteArray("public"));
        const auto & vbs = std::get<Pdu>(m->pdu).varbinds;
        QCOMPARE(vbs[0].value.counter64().value(), 18446744073709551615ULL);
        QCOMPARE(vbs[1].value.type(), Value::Type::NoSuchObject);
        QCOMPARE(vbs[2].value.type(), Value::Type::EndOfMibView);
        QCOMPARE(vbs[0].oid.toString(), QStringLiteral("1.3.6.1.2.1.31.1.1.1.6.1"));
    }

    void fullRoundTripThroughPublicApi() {
        Message msg;
        msg.version = Version::V2c;
        msg.community = "round";
        msg.pdu = Pdu{.type = PduType::Response,
                      .requestId = -123456,
                      .errorStatus = ErrorStatus::NoError,
                      .varbinds = {
                          VarBind{{1, 3, 6, 1, 1}, Value::counter64(1)},
                          VarBind{{1, 3, 6, 1, 2}, Value::ipAddress(QHostAddress(QStringLiteral("10.0.0.1")))},
                          VarBind{{1, 3, 6, 1, 3}, Value::opaque(QByteArray("\x9f\x78\x04\x42\x28\x00\x00", 7))},
                          VarBind{{1, 3, 6, 1, 4}, Value::noSuchInstance()},
                          VarBind{{1, 3, 6, 1, 5}, Value::integer(-2147483647 - 1)},
                      }};
        auto encoded = msg.encode();
        QVERIFY2(encoded.has_value(), qPrintable(encoded ? QString() : encoded.error().text()));
        const auto decoded = decodeOrFail(*encoded);
        QCOMPARE(decoded, msg); // full structural equality
    }

    void trapV1RoundTripThroughPublicApi() {
        Message msg;
        msg.version = Version::V1;
        msg.community = "trap";
        msg.pdu = TrapPduV1{.enterprise = {1, 3, 6, 1, 4, 1, 42},
                            .agentAddr = QHostAddress(QStringLiteral("198.51.100.7")),
                            .genericTrap = GenericTrap::LinkDown,
                            .specificTrap = 0,
                            .timeStamp = 4294967295U,
                            .varbinds = {VarBind{{1, 3, 6, 1, 2, 1, 2, 2, 1, 1, 3}, Value::integer(3)}}};
        auto encoded = msg.encode();
        QVERIFY2(encoded.has_value(), qPrintable(encoded ? QString() : encoded.error().text()));
        QCOMPARE(decodeOrFail(*encoded), msg);
    }

    // ---- validation ------------------------------------------------------------ //

    void validateRejectsVersionMismatches_data() {
        QTest::addColumn<Message>("message");
        {
            Message m; // Counter64 in v1
            m.version = Version::V1;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::Response, .varbinds = {VarBind{{1, 3, 6}, Value::counter64(1)}}};
            QTest::newRow("counter64 in v1") << m;
        }
        {
            Message m; // exception value in v1
            m.version = Version::V1;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::Response, .varbinds = {VarBind{{1, 3, 6}, Value::noSuchObject()}}};
            QTest::newRow("exception in v1") << m;
        }
        {
            Message m; // exception outside a Response
            m.version = Version::V2c;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::SetRequest, .varbinds = {VarBind{{1, 3, 6}, Value::endOfMibView()}}};
            QTest::newRow("exception in SetRequest") << m;
        }
        {
            Message m; // GetBulk needs v2c
            m.version = Version::V1;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::GetBulkRequest};
            QTest::newRow("getbulk in v1") << m;
        }
        {
            Message m; // v2c error-status in a v1 message
            m.version = Version::V1;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::Response, .errorStatus = ErrorStatus::NotWritable};
            QTest::newRow("v2c error-status in v1") << m;
        }
        {
            Message m; // v1 trap inside a v2c message
            m.version = Version::V2c;
            m.community = "c";
            m.pdu =
                TrapPduV1{.enterprise = {1, 3, 6, 1, 4, 1, 42}, .agentAddr = QHostAddress(QStringLiteral("192.0.2.1"))};
            QTest::newRow("v1 trap in v2c") << m;
        }
        {
            Message m; // error-index beyond varbind count
            m.version = Version::V2c;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::Response,
                        .errorStatus = ErrorStatus::WrongType,
                        .errorIndex = 2,
                        .varbinds = {VarBind{{1, 3, 6}, Value()}}};
            QTest::newRow("error-index out of range") << m;
        }
        {
            Message m; // negative max-repetitions
            m.version = Version::V2c;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::GetBulkRequest, .maxRepetitions = -1};
            QTest::newRow("negative max-repetitions") << m;
        }
        {
            Message m; // IPv6 in an IpAddress value
            m.version = Version::V2c;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::Response,
                        .varbinds = {VarBind{{1, 3, 6}, Value::ipAddress(QHostAddress(QStringLiteral("::1")))}}};
            QTest::newRow("ipv6 IpAddress") << m;
        }
        {
            Message m; // trap generic-trap out of range
            m.version = Version::V1;
            m.community = "c";
            m.pdu = TrapPduV1{.enterprise = {1, 3, 6, 1, 4, 1, 42},
                              .agentAddr = QHostAddress(QStringLiteral("192.0.2.1")),
                              .genericTrap = static_cast<GenericTrap>(7)};
            QTest::newRow("generic-trap 7") << m;
        }
        {
            Message m; // invalid OID (single arc)
            m.version = Version::V2c;
            m.community = "c";
            m.pdu = Pdu{.type = PduType::GetRequest, .varbinds = {VarBind{Oid{1}, Value()}}};
            QTest::newRow("invalid varbind OID") << m;
        }
    }

    void validateRejectsVersionMismatches() {
        QFETCH(Message, message);
        QVERIFY(message.validate().has_value());
        auto encoded = message.encode(); // encode() always validates
        QVERIFY(!encoded.has_value());
        QCOMPARE(encoded.error().kind(), Error::Kind::Semantic);
    }

    void decodeIsLenientAboutSemantics() {
        // Counter64 inside a v1 message: BER-valid, semantically wrong.
        // decode() accepts it; validate() reports the problem.
        Message sloppy;
        sloppy.version = Version::V2c;
        sloppy.community = "c";
        sloppy.pdu = Pdu{.type = PduType::Response, .varbinds = {VarBind{{1, 3, 6}, Value::counter64(9)}}};
        auto bytes = sloppy.encode();
        QVERIFY(bytes.has_value());
        (*bytes)[4] = '\x00'; // flip version octet to v1

        auto decoded = Message::decode(*bytes);
        QVERIFY(decoded.has_value());
        QCOMPARE(decoded->version, Version::V1);
        QVERIFY(decoded->validate().has_value()); // flagged, not refused
    }

    void decodeRejectsUnsupportedVersion() {
        // version 3 has a different message structure; this layer refuses it.
        Message m;
        m.version = Version::V2c;
        m.community = "c";
        m.pdu = Pdu{};
        auto bytes = m.encode();
        QVERIFY(bytes.has_value());
        (*bytes)[4] = '\x03';
        auto decoded = Message::decode(*bytes);
        QVERIFY(!decoded.has_value());
        QCOMPARE(decoded.error().kind(), Error::Kind::Semantic);
        QVERIFY(decoded.error().text().contains(QStringLiteral("version")));
    }

    void decodeRejectsFiveOctetIpAddress() {
        // RFC 2578 §7.1.5: IpAddress is exactly 4 octets. 40 05 here.
        // 30 24 02 01 01 04 01 63 a0 1c 02 01 01 02 01 00 02 01 00
        // 30 11 30 0f 06 06 2b 06 01 02 01 01 40 05 0a 00 00 01 02
        auto decoded = Message::decode(
            hexToBytes("3024020101040163a01c020101020100020100301130 0f06062b0601020101 40050a00000102"));
        QVERIFY(!decoded.has_value());
        QCOMPARE(decoded.error().kind(), Error::Kind::Semantic);
        QVERIFY(decoded.error().text().contains(QStringLiteral("4 octets")));
    }

    void decodeReportsBerErrors() {
        auto decoded = Message::decode(hexToBytes("3005020101")); // truncated
        QVERIFY(!decoded.has_value());
        QCOMPARE(decoded.error().kind(), Error::Kind::Ber);
        QVERIFY(decoded.error().offset() >= 0);
        QVERIFY(!decoded.error().text().isEmpty());
    }

    void versionFromStringParsesCliSpellings() {
        QCOMPARE(versionFromString(QStringLiteral("1")).value(), Version::V1);
        QCOMPARE(versionFromString(QStringLiteral("2c")).value(), Version::V2c);
        QCOMPARE(versionFromString(QStringLiteral("2C")).value(), Version::V2c);
        QCOMPARE(versionFromString(QStringLiteral("3")).value(), Version::V3);
        QCOMPARE(versionFromString(QStringLiteral("v1")).value(), Version::V1);
        QCOMPARE(versionFromString(QStringLiteral("V2c")).value(), Version::V2c);
        QCOMPARE(versionFromString(QStringLiteral("SNMPv3")).value(), Version::V3);
        QCOMPARE(versionFromString(QStringLiteral(" 2c ")).value(), Version::V2c);
        for (const char16_t * bad : {u"", u"2", u"v2", u"4", u"one", u"2c2", u"v"})
            QVERIFY2(!versionFromString(QStringView(bad)).has_value(), qPrintable(QStringView(bad).toString()));
    }

    // ---- RFC 3417 §8: indefinite-length BER is prohibited in SNMP ---------------- //

    void acceptsIndefiniteLengthOnReceive() {
        // DEV-2 (FINAL team ruling): RFC 3417 §8's definite-length rule
        // constrains encoders only; receive is liberal. PINNED here so the
        // behavior cannot regress in either direction without revisiting
        // the ruling.
        const auto definite =
            hexToBytes("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        const auto expected = decodeOrFail(definite);

        // Outer SEQUENCE in indefinite form (30 80 ... 00 00).
        const QByteArray outerIndef = hexToBytes("3080") + definite.mid(2) + QByteArray::fromHex("0000");
        QCOMPARE(decodeOrFail(outerIndef), expected);
        QCOMPARE(peekRequestId(outerIndef).value(), 0x1234);

        // Nested indefinite PDU (a0 80 ... 00 00) inside a definite outer.
        const auto pduBody = QByteArray::fromHex("02021234020100020100300e300c06082b060102010101000500");
        const QByteArray nested =
            QByteArray::fromHex("02010104067075626c6963a080") + pduBody + QByteArray::fromHex("0000");
        const QByteArray msg = QByteArray::fromHex(QByteArray("30") + QByteArray::number(nested.size(), 16)) + nested;
        QCOMPARE(decodeOrFail(msg), expected);

        // ...while EMISSION stays canonical: re-encoding the liberally
        // received message yields the definite minimal-length bytes.
        QCOMPARE(decodeOrFail(outerIndef).encode().value(), definite);
    }

    // ---- peekVersion (single-socket version dispatch) ----------------------------- //

    void peekVersionReadsAnyVersion() {
        QCOMPARE(peekVersion(hexToBytes("302702010104067075626c6963a01a0202123402010002010030"
                                        "0e300c06082b060102010101000500"))
                     .value(),
                 1);
        QCOMPARE(peekVersion(hexToBytes("3032020100040770726976617465a0240203fe1dc0020100020100301730"
                                        "15060d2b06010201041401010a00000140040a000001"))
                     .value(),
                 0);
        QCOMPARE(peekVersion(hexToBytes("300e0201033009020100020100020103")).value(), 3);
        QCOMPARE(peekVersion(QByteArray()), std::nullopt);
        QCOMPARE(peekVersion(hexToBytes("0500")), std::nullopt);
    }

    // ---- peekRequestId (transport correlation fast path) ------------------------ //

    void peekRequestIdMatchesFullDecode() {
        const QByteArray vectors[] = {
            // GetRequest 0x1234, GetBulk 0x07654321, Response 0x1234, v1 Get -123456
            hexToBytes("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500"),
            hexToBytes("303602010104067075626c6963a52902040765432102010102010a301b300c06"
                       "082b060102010101000500300b06072b0601020102020500"),
            hexToBytes("304f02010104067075626c6963a2420202123402010002010030363018060b2b060102011f0101010601"
                       "460900ffffffffffffffff300c06082b060102010109008000300c06082b060102010108008200"),
            hexToBytes("3032020100040770726976617465a0240203fe1dc00201000201003017301506"
                       "0d2b06010201041401010a00000140040a000001"),
        };
        for (const auto & bytes : vectors) {
            const auto peeked = peekRequestId(bytes);
            const auto decoded = Message::decode(bytes);
            QVERIFY(peeked.has_value());
            QVERIFY(decoded.has_value());
            QCOMPARE(*peeked, decoded->requestId().value());
        }
    }

    void peekRequestIdReturnsNulloptForV1Trap() {
        QCOMPARE(peekRequestId(hexToBytes("303702010004067075626c6963a42a06062b060104012a4004c0000201020106"
                                          "020111430301e240300f300d06082b060104012a0100020107")),
                 std::nullopt);
    }

    void peekRequestIdNeverChokesOnGarbage() {
        const auto valid =
            hexToBytes("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        // Every truncation makes some TLV header or length run past the end.
        for (qsizetype len = 0; len < valid.size(); ++len)
            QCOMPARE(peekRequestId(valid.left(len)), std::nullopt);

        QCOMPARE(peekRequestId(QByteArray()), std::nullopt);
        QCOMPARE(peekRequestId(hexToBytes("0500")), std::nullopt);           // not a SEQUENCE
        QCOMPARE(peekRequestId(hexToBytes("30050201010401")), std::nullopt); // truncated community
        // SNMPv3 framing: msgGlobalData SEQUENCE where v1/v2c put the community.
        QCOMPARE(peekRequestId(hexToBytes("300e0201033009020100020100020103")), std::nullopt);
        // Unknown PDU tag [9].
        QCOMPARE(peekRequestId(
                     hexToBytes("302702010104067075626c6963a91a02021234020100020100300e300c06082b060102010101000500")),
                 std::nullopt);
        // request-id is an OCTET STRING, not an INTEGER.
        QCOMPARE(peekRequestId(
                     hexToBytes("302702010104067075626c6963a01a04021234020100020100300e300c06082b060102010101000500")),
                 std::nullopt);
        // 256 bytes of noise.
        QByteArray noise(256, '\xa5');
        QCOMPARE(peekRequestId(noise), std::nullopt);
    }

    void peekCommunityExtractsView() {
        const auto pub =
            hexToBytes("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        const auto priv = hexToBytes("3032020100040770726976617465a0240203fe1dc00201000201003017301506"
                                     "0d2b06010201041401010a00000140040a000001");
        QCOMPARE(peekCommunity(pub).value(), QByteArrayView("public"));
        QCOMPARE(peekCommunity(priv).value(), QByteArrayView("private"));

        // The result is a zero-copy view INTO the datagram.
        const auto view = peekCommunity(pub).value();
        QVERIFY(view.data() >= pub.constData() && view.data() < pub.constData() + pub.size());

        // Garbage, truncations, and v3 framing yield nullopt.
        for (qsizetype len = 0; len < 13; ++len) // any cut before the community ends
            QCOMPARE(peekCommunity(pub.left(len)), std::nullopt);
        QCOMPARE(peekCommunity(hexToBytes("0500")), std::nullopt);
        QCOMPARE(peekCommunity(hexToBytes("300e0201033009020100020100020103")), std::nullopt);
    }

    void peekMsgIdReadsV3Header() {
        // Hand-built v3 discovery probe (noAuthNoPriv, reportable), validated
        // against pysnmp's SNMPv3Message schema decode: msgID 0x210d4b7a,
        // msgMaxSize 65507, flags 04, security model 3.
        const auto v3 = hexToBytes("303e020103"
                                   "30110204210d4b7a020300ffe3040104020103"
                                   "0410300e0400020100020100040004000400"
                                   "301404000400a00e02040a0b0c0d0201000201003000");
        QCOMPARE(peekMsgId(v3).value(), qint32(0x210d4b7a));

        // The v1/v2c peeks refuse the v3 envelope, and vice versa.
        QCOMPARE(peekRequestId(v3), std::nullopt);
        QCOMPARE(peekCommunity(v3), std::nullopt);
        const auto v2c =
            hexToBytes("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        QCOMPARE(peekMsgId(v2c), std::nullopt); // version 1, not 3

        // Truncations and garbage: never throw, always nullopt.
        for (qsizetype len = 0; len < v3.size(); ++len)
            QCOMPARE(peekMsgId(v3.left(len)), std::nullopt);
        QCOMPARE(peekMsgId(QByteArray()), std::nullopt);
        QCOMPARE(peekMsgId(hexToBytes("300502010304")), std::nullopt); // truncated header data
    }

    void peekRequestIdToleratesSloppySenders() {
        // pyasn1-style non-minimal INT32_MIN (5 octets) — the full decode
        // rejects this datagram, but the peek still correlates it.
        const auto sloppy = hexToBytes("3034020100040770726976617465a0260205ff8000000002010002010030173015"
                                       "060d2b06010201041401010a00000140040a000001");
        QCOMPARE(peekRequestId(sloppy).value(), qint32(-2147483648));
        QVERIFY(!Message::decode(sloppy).has_value());

        // A request-id wider than 32 bits is no id at all.
        const auto wide = hexToBytes("302c02010104067075626c6963a01f0207012345678901230201000201003"
                                     "00e300c06082b060102010101000500");
        QCOMPARE(peekRequestId(wide), std::nullopt);
    }
};

QTEST_GUILESS_MAIN(TestMessage)
#include "test_message.moc"
