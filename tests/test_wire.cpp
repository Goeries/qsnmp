// Tests for qsnmp/wire.hpp — the 1:1 BER mapping layer (v1 + v2c).
//
// Known-answer vectors were generated with pysnmp 7.1.x / pyasn1 0.6.3
// (cross-implementation check) except the sysDescr GetRequest, which is the
// hand-verified vector from the research smoke test.
#include <QtTest/QtTest>

#include <array>
#include <cstdint>
#include <string_view>

#include <qsnmp/wire.hpp>

using namespace qsnmp;

namespace {

asn1::bytes_view view(const QByteArray & b) {
    return asn1::buffer_view(b);
}

QByteArray toQ(const std::vector<std::byte> & v) {
    return QByteArray(reinterpret_cast<const char *>(v.data()), static_cast<qsizetype>(v.size()));
}

asn1::bytes ostr(std::string_view s) {
    return asn1::bytes::copy(asn1::buffer_view(s));
}

wire::ip_address ip4(unsigned char a, unsigned char b, unsigned char c, unsigned char d) {
    return wire::ip_address{asn1::bytes::copy(asn1::buffer_view(std::array<unsigned char, 4>{a, b, c, d}))};
}

// Decode a whole message, failing the test on error. The macro OWNS a copy
// of the input bytes (buffer_<msgVar>) for the enclosing scope's lifetime:
// the wire layer BORROWS from its input by design, so decoding from a
// temporary QByteArray would leave every view in the result dangling — a
// use-after-free that release builds survived by luck until ASan caught it.
// QByteArray is implicitly shared, so the copy is a refcount bump.
#define DECODE_OR_FAIL(msgVar, bytesQ)                                                                                 \
    const QByteArray buffer_##msgVar = (bytesQ);                                                                       \
    auto decoded_##msgVar = wire::decode(view(buffer_##msgVar));                                                       \
    QVERIFY2(decoded_##msgVar.has_value(),                                                                             \
             qPrintable(QStringLiteral("decode failed: %1 at offset %2")                                               \
                            .arg(QLatin1StringView(asn1::message(decoded_##msgVar.error().code)))                      \
                            .arg(decoded_##msgVar.error().offset)));                                                   \
    wire::message & msgVar = *decoded_##msgVar

} // namespace

class TestWire : public QObject {
    Q_OBJECT

private slots:
    // ---- known-answer vectors ------------------------------------------ //

    void katGetSysDescr() {
        // v2c GetRequest sysDescr.0, community "public", reqid 0x1234.
        wire::message msg{
            .version = wire::version_2c,
            .community = ostr("public"),
            .data = asn1::implicit<0, wire::pdu>{{
                .request_id = 0x1234,
                .error_status = 0,
                .error_index = 0,
                .bindings = {{*asn1::oid::parse("1.3.6.1.2.1.1.1.0"), wire::value{asn1::null}}},
            }},
        };
        auto enc = wire::encode(msg);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(),
                 QByteArray("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500"));

        DECODE_OR_FAIL(m, toQ(*enc));
        QCOMPARE(m.version, wire::version_2c);
        QCOMPARE(toQ({m.community.span().begin(), m.community.span().end()}), QByteArray("public"));
        auto * req = std::get_if<asn1::implicit<0, wire::pdu>>(&m.data);
        QVERIFY(req);
        QCOMPARE(req->value.request_id, 0x1234);
        QCOMPARE(req->value.bindings.size(), std::size_t{1});
        QCOMPARE(req->value.bindings[0].name.to_string(), std::string("1.3.6.1.2.1.1.1.0"));
        QVERIFY(std::holds_alternative<asn1::null_t>(req->value.bindings[0].v));
    }

    void katV1Trap() {
        // RFC 1157 §4.1.6: enterprise 1.3.6.1.4.1.42, agent 192.0.2.1,
        // generic 6 (enterpriseSpecific), specific 17, timestamp 123456,
        // varbind 1.3.6.1.4.1.42.1.0 = Integer32(7).
        const auto bytes = QByteArray::fromHex("303702010004067075626c6963a42a06062b060104012a4004c000020102010602"
                                               "0111430301e240300f300d06082b060104012a0100020107");
        DECODE_OR_FAIL(m, bytes);
        QCOMPARE(m.version, wire::version_1);
        auto * trap = std::get_if<asn1::implicit<4, wire::trap_pdu>>(&m.data);
        QVERIFY(trap);
        QCOMPARE(trap->value.enterprise.to_string(), std::string("1.3.6.1.4.1.42"));
        const auto addr = trap->value.agent_addr.value.span();
        QCOMPARE(addr.size(), std::size_t{4});
        QCOMPARE(std::to_integer<int>(addr[0]), 192);
        QCOMPARE(std::to_integer<int>(addr[3]), 1);
        QCOMPARE(trap->value.generic_trap, 6);
        QCOMPARE(trap->value.specific_trap, 17);
        QCOMPARE(trap->value.time_stamp.value, 123456U);
        QCOMPARE(trap->value.bindings.size(), std::size_t{1});
        QCOMPARE(std::get<std::int32_t>(trap->value.bindings[0].v), 7);

        // No request-id on a v1 trap; tag introspection works.
        QCOMPARE(wire::pdu_tag(m.data), 4U);
        QVERIFY(!wire::request_id(m.data).has_value());

        // Re-encode byte-exact (both sides emit minimal definite BER).
        auto enc = wire::encode(m);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(), bytes.toHex());
    }

    void katGetBulk() {
        // RFC 3416 §4.2.3: reqid 0x07654321, non-repeaters 1, max-reps 10.
        const auto bytes = QByteArray::fromHex("303602010104067075626c6963a52902040765432102010102010a301b300c0608"
                                               "2b060102010101000500300b06072b0601020102020500");
        DECODE_OR_FAIL(m, bytes);
        auto * bulk = std::get_if<asn1::implicit<5, wire::bulk_pdu>>(&m.data);
        QVERIFY(bulk);
        QCOMPARE(bulk->value.request_id, 0x07654321);
        QCOMPARE(bulk->value.non_repeaters, 1);
        QCOMPARE(bulk->value.max_repetitions, 10);
        QCOMPARE(bulk->value.bindings.size(), std::size_t{2});
        QCOMPARE(bulk->value.bindings[1].name.to_string(), std::string("1.3.6.1.2.1.2.2"));
        QCOMPARE(wire::pdu_tag(m.data), 5U);
        QCOMPARE(wire::request_id(m.data).value_or(-1), 0x07654321);

        auto enc = wire::encode(m);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(), bytes.toHex());
    }

    void katCounter64AndExceptions() {
        // Response: Counter64 max, noSuchObject [0], endOfMibView [2].
        const auto bytes =
            QByteArray::fromHex("304f02010104067075626c6963a2420202123402010002010030363018060b2b060102011f01010106"
                                "01460900ffffffffffffffff300c06082b060102010109008000300c06082b060102010108008200");
        DECODE_OR_FAIL(m, bytes);
        auto * resp = std::get_if<asn1::implicit<2, wire::pdu>>(&m.data);
        QVERIFY(resp);
        const auto & vbs = resp->value.bindings;
        QCOMPARE(vbs.size(), std::size_t{3});
        QCOMPARE(std::get<wire::counter64>(vbs[0].v).value, 18446744073709551615ULL);
        QVERIFY(std::holds_alternative<wire::no_such_object>(vbs[1].v));
        QVERIFY(std::holds_alternative<wire::end_of_mib_view>(vbs[2].v));

        auto enc = wire::encode(m);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(), bytes.toHex());
    }

    void katNegativeRequestIdAndIpAddress() {
        // v1 GetRequest, community "private", reqid -123456, IpAddress value.
        const auto bytes = QByteArray::fromHex("3032020100040770726976617465a0240203fe1dc00201000201003017301506"
                                               "0d2b06010201041401010a00000140040a000001");
        DECODE_OR_FAIL(m, bytes);
        QCOMPARE(m.version, wire::version_1);
        auto * req = std::get_if<asn1::implicit<0, wire::pdu>>(&m.data);
        QVERIFY(req);
        QCOMPARE(req->value.request_id, -123456);
        const auto & ip = std::get<wire::ip_address>(req->value.bindings[0].v);
        QCOMPARE(ip.value.span().size(), std::size_t{4});
        QCOMPARE(std::to_integer<int>(ip.value.span()[0]), 10);
        QCOMPARE(std::to_integer<int>(ip.value.span()[3]), 1);

        auto enc = wire::encode(m);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(), bytes.toHex());
    }

    void katAllApplicationTypes() {
        // Response exercising TimeTicks, Counter32 max, Gauge32, IpAddress,
        // Opaque, OCTET STRING, OBJECT IDENTIFIER — long-form length (0x81).
        const auto bytes = QByteArray::fromHex(
            "3081ae02010104067075626c6963a281a0020163020100020100308194300f06082b06010201010300430301e2403013060a2b"
            "060102010202010a01410500ffffffff3012060a2b06010201020201050142043b9aca003012060a2b06010201041401010140"
            "04c0a80101301306082b060104012a020044079f780442280000301706082b06010201010100040b4c696e75782071736e6d70"
            "301606082b06010201010200060a2b06010401bf0803020a");
        DECODE_OR_FAIL(m, bytes);
        auto * resp = std::get_if<asn1::implicit<2, wire::pdu>>(&m.data);
        QVERIFY(resp);
        const auto & vbs = resp->value.bindings;
        QCOMPARE(vbs.size(), std::size_t{7});
        QCOMPARE(std::get<wire::time_ticks>(vbs[0].v).value, 123456U);
        QCOMPARE(std::get<wire::counter32>(vbs[1].v).value, 4294967295U);
        QCOMPARE(std::get<wire::gauge32>(vbs[2].v).value, 1000000000U);
        QCOMPARE(std::get<wire::ip_address>(vbs[3].v).value.span().size(), std::size_t{4});
        QCOMPARE(std::get<wire::opaque>(vbs[4].v).value.size(), std::size_t{7});
        const auto str = std::get<asn1::bytes>(vbs[5].v).span();
        QCOMPARE(QByteArray(reinterpret_cast<const char *>(str.data()), static_cast<qsizetype>(str.size())),
                 QByteArray("Linux qsnmp"));
        QCOMPARE(std::get<asn1::oid>(vbs[6].v).to_string(), std::string("1.3.6.1.4.1.8072.3.2.10"));

        auto enc = wire::encode(m);
        QVERIFY(enc.has_value());
        QCOMPARE(toQ(*enc).toHex(), bytes.toHex());
    }

    // ---- round-trips ----------------------------------------------------- //

    void roundTripEveryValueAlternative() {
        wire::message
            msg{
                .version = wire::version_2c,
                .community = ostr("rt"),
                .data =
                    asn1::implicit<2, wire::pdu>{
                        {
                            .request_id = -2147483647 - 1, // INT32_MIN, minimal form on our side
                            .error_status = 0,
                            .error_index = 0,
                            .bindings =
                                {
                                    {{1, 3, 1}, wire::value{asn1::null}},
                                    {{1, 3, 2}, wire::value{std::int32_t{-2147483647 - 1}}},
                                    {{1, 3, 3}, wire::value{std::int32_t{2147483647}}},
                                    {{1, 3, 4}, wire::value{ostr("")}}, // empty OCTET STRING
                                    {{1, 3, 5}, wire::value{ostr("octets")}},
                                    // multibyte arcs: 2^32 and 2^63 exercise §8.19 encoding
                                    {{1, 3, 6}, wire::value{asn1::oid{1, 3, 4294967296ULL, 9223372036854775808ULL, 1}}},
                                    {{1, 3, 7}, wire::value{ip4(0, 0, 0, 0)}},
                                    {{1, 3, 8}, wire::value{wire::counter32{0}}},
                                    {{1, 3, 9}, wire::value{wire::counter32{4294967295U}}},
                                    {{1, 3, 10}, wire::value{wire::gauge32{4294967295U}}},
                                    {{1, 3, 11}, wire::value{wire::time_ticks{0}}},
                                    {{1, 3, 12}, wire::value{wire::opaque{ostr("\x9f\x78\x04")}}},
                                    {{1, 3, 13}, wire::value{wire::counter64{0}}},
                                    {{1, 3, 14}, wire::value{wire::counter64{18446744073709551615ULL}}},
                                    {{1, 3, 15}, wire::value{wire::no_such_object{}}},
                                    {{1, 3, 16}, wire::value{wire::no_such_instance{}}},
                                    {{1, 3, 17}, wire::value{wire::end_of_mib_view{}}},
                                },
                        }},
            };
        auto enc = wire::encode(msg);
        QVERIFY(enc.has_value());
        DECODE_OR_FAIL(m, toQ(*enc));
        auto * resp = std::get_if<asn1::implicit<2, wire::pdu>>(&m.data);
        QVERIFY(resp);
        const auto & in = std::get<asn1::implicit<2, wire::pdu>>(msg.data).value.bindings;
        const auto & out = resp->value.bindings;
        QCOMPARE(out.size(), in.size());
        for (std::size_t i = 0; i < in.size(); ++i) {
            QVERIFY2(out[i].name == in[i].name, qPrintable(QString::number(i)));
            QVERIFY2(out[i].v == in[i].v, qPrintable(QStringLiteral("value mismatch at %1").arg(i)));
        }
        QCOMPARE(resp->value.request_id, -2147483647 - 1);
    }

    void roundTripEmptyVarBindList() {
        wire::message msg{.version = wire::version_2c,
                          .community = ostr("public"),
                          .data = asn1::implicit<1, wire::pdu>{{.request_id = 1, .bindings = {}}}};
        auto enc = wire::encode(msg);
        QVERIFY(enc.has_value());
        DECODE_OR_FAIL(m, toQ(*enc));
        auto * p = std::get_if<asn1::implicit<1, wire::pdu>>(&m.data);
        QVERIFY(p);
        QVERIFY(p->value.bindings.empty());
    }

    void versionFieldDistinguishesV1V2c() {
        for (auto [version, expectedByte] : {std::pair{wire::version_1, '\x00'}, std::pair{wire::version_2c, '\x01'}}) {
            wire::message msg{
                .version = version, .community = ostr("c"), .data = asn1::implicit<0, wire::pdu>{{.request_id = 1}}};
            auto enc = wire::encode(msg);
            QVERIFY(enc.has_value());
            // 30 LL 02 01 <version> ...
            QCOMPARE(static_cast<char>((*enc)[4]), expectedByte);
        }
    }

    // ---- ownership ------------------------------------------------------- //

    // These two tests deliberately do NOT use DECODE_OR_FAIL: the macro
    // keeps the decode buffer alive (that is its job), but here the buffer
    // must genuinely DIE so that to_owned()'s detach guarantee is the only
    // thing keeping the data valid — ASan turns any regression into a hard
    // use-after-free instead of a lucky pass.
    void decodeIsZeroCopyUntilToOwned() {
        wire::message m;
        {
            // Heap storage scoped tighter than `m`; poisoned, then freed.
            QByteArray buffer = QByteArray::fromHex(
                "3081ae02010104067075626c6963a281a0020163020100020100308194300f06082b06010201010300430301e240301306"
                "0a2b060102010202010a01410500ffffffff3012060a2b06010201020201050142043b9aca003012060a2b060102010414"
                "0101014004c0a80101301306082b060104012a020044079f780442280000301706082b06010201010100040b4c696e7578"
                "2071736e6d70301606082b06010201010200060a2b06010401bf0803020a");
            auto decoded = wire::decode(view(buffer));
            QVERIFY(decoded.has_value());

            // Zero-copy claim: community is a view into `buffer`, not a copy.
            QVERIFY(!decoded->community.owning());

            wire::to_owned(*decoded);
            QVERIFY(decoded->community.owning());

            m = std::move(*decoded);
            buffer.fill('\xaa'); // poison for non-sanitizer builds...
        } // ...and free outright: any surviving view is now a hard UAF.

        const auto comm = m.community.span();
        QCOMPARE(QByteArray(reinterpret_cast<const char *>(comm.data()), static_cast<qsizetype>(comm.size())),
                 QByteArray("public"));
        auto * resp = std::get_if<asn1::implicit<2, wire::pdu>>(&m.data);
        QVERIFY(resp);
        const auto str = std::get<asn1::bytes>(resp->value.bindings[5].v).span();
        QCOMPARE(QByteArray(reinterpret_cast<const char *>(str.data()), static_cast<qsizetype>(str.size())),
                 QByteArray("Linux qsnmp"));
        QCOMPARE(std::get<wire::ip_address>(resp->value.bindings[3].v).value.span().size(), std::size_t{4});
        QCOMPARE(std::to_integer<int>(std::get<wire::ip_address>(resp->value.bindings[3].v).value.span()[0]), 192);
    }

    void toOwnedDetachesV1TrapAgentAddr() {
        wire::message m;
        {
            QByteArray buffer = QByteArray::fromHex("303702010004067075626c6963a42a06062b060104012a4004c000020102010602"
                                                    "0111430301e240300f300d06082b060104012a0100020107");
            auto decoded = wire::decode(view(buffer));
            QVERIFY(decoded.has_value());
            wire::to_owned(*decoded);
            m = std::move(*decoded);
            buffer.fill('\xaa');
        } // decode buffer freed; owned data must survive on its own.
        auto * trap = std::get_if<asn1::implicit<4, wire::trap_pdu>>(&m.data);
        QVERIFY(trap);
        QCOMPARE(std::to_integer<int>(trap->value.agent_addr.value.span()[0]), 192);
        QCOMPARE(std::to_integer<int>(trap->value.agent_addr.value.span()[3]), 1);
    }

    // ---- malformed input -------------------------------------------------- //

    void rejectsEveryTruncation() {
        const auto full =
            QByteArray::fromHex("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        for (qsizetype len = 0; len < full.size(); ++len) {
            auto r = wire::decode(view(full.left(len)));
            QVERIFY2(!r.has_value(), qPrintable(QStringLiteral("accepted truncation at %1").arg(len)));
        }
    }

    void rejectsTrailingData() {
        auto bytes =
            QByteArray::fromHex("302702010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        bytes.append('\x00');
        auto r = wire::decode(view(bytes));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().code, asn1::errc::trailing_data);
    }

    void rejectsMalformedStructures_data() {
        QTest::addColumn<QByteArray>("hex");
        QTest::newRow("empty input") << QByteArray("");
        QTest::newRow("not a sequence") << QByteArray("0500");
        QTest::newRow("version is octet string") // 04 01 01 instead of 02 01 01
            << QByteArray("302704010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        QTest::newRow("unknown pdu tag [9]")
            << QByteArray("302702010104067075626c6963a91a02021234020100020100300e300c06082b060102010101000500");
        QTest::newRow("pdu tag primitive not constructed") // a0 -> 80
            << QByteArray("302702010104067075626c6963801a02021234020100020100300e300c06082b060102010101000500");
        QTest::newRow("outer length larger than content") // 30 7f ...
            << QByteArray("307f02010104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        QTest::newRow("varbind value missing") // inner 30 0a holds only the OID
            << QByteArray("302502010104067075626c6963a01802021234020100020100300c300a06082b06010201010100");
        QTest::newRow("non-minimal INTEGER version (X.690 8.3.2)")
            << QByteArray("30280202000104067075626c6963a01a02021234020100020100300e300c06082b060102010101000500");
        QTest::newRow("oid arc overflow (>64-bit subidentifier)") // ten 7-bit septets = 70 bits
            << QByteArray("302b02010104067075626c6963a01e0202123402010002010030123010060c2b81808080808080808080"
                          "80000500");
        // pyasn1 0.6.3 emits this non-minimal INT32_MIN (02 05 ff 80 00 00 00);
        // X.690 §8.3.2 forbids it even in BER, and we reject it — documented
        // interop caveat for the pysnmp harness (avoid boundary negatives).
        QTest::newRow("pyasn1 non-minimal INT32_MIN request-id")
            << QByteArray("3034020100040770726976617465a0260205ff8000000002010002010030173015060d2b0601020104140101"
                          "0a00000140040a000001");
    }

    void rejectsMalformedStructures() {
        QFETCH(QByteArray, hex);
        auto r = wire::decode(view(QByteArray::fromHex(hex)));
        QVERIFY(!r.has_value());
    }

    // GetBulk inside a v1 message decodes at this layer (lenient semantics —
    // version legality is the public layer's validate()); it must NOT crash
    // or misparse. The same applies to Counter64 under v1.
    void lenientVersionSemanticsAtWireLayer() {
        // Same GetBulk vector, version byte flipped to 0 (v1).
        const auto bytes = QByteArray::fromHex("303602010004067075626c6963a52902040765432102010102010a301b300c0608"
                                               "2b060102010101000500300b06072b0601020102020500");
        DECODE_OR_FAIL(m, bytes);
        QCOMPARE(m.version, wire::version_1);
        auto * bulk = std::get_if<asn1::implicit<5, wire::bulk_pdu>>(&m.data);
        QVERIFY(bulk);
    }
};

QTEST_GUILESS_MAIN(TestWire)
#include "test_wire.moc"
