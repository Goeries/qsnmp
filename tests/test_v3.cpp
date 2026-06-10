// Tests for SNMPv3 (wire_v3.hpp, v3message.hpp) and USM (usm.hpp).
//
// Key-localization acceptance tests are driven by the committed, three-way
// verified KAT file tests/data/rfc3414_usm_kats.txt (RFC 3414 A.3/A.5 +
// derived SHA-2 vectors). The envelope known-answer vector was validated
// against pysnmp's SNMPv3Message schema decode.
#include <QtTest/QtTest>

#include <QtCore/QFile>
#include <QtCore/QMap>

#include <qsnmp/usm.hpp>

using namespace qsnmp;

namespace {

QMap<QString, QByteArray> g_kats; // name -> raw bytes (parsed from hex)

QByteArray kat(const char * name) {
    if (!g_kats.contains(QLatin1StringView(name)))
        qFatal("KAT '%s' missing from rfc3414_usm_kats.txt", name);
    return g_kats.value(QLatin1StringView(name));
}

V3Message discoveryProbe() {
    V3Message msg;
    msg.msgId = 0x210d4b7a;
    msg.msgMaxSize = 65507;
    msg.reportable = true;
    msg.securityLevel = SecurityLevel::NoAuthNoPriv;
    ScopedPdu sp;
    sp.pdu = Pdu{.type = PduType::GetRequest, .requestId = 0x0a0b0c0d};
    msg.scopedPduData = std::move(sp);
    return msg;
}

// A representative authenticated message: response with varbinds.
V3Message sampleAuthMessage() {
    V3Message msg;
    msg.msgId = 77;
    msg.reportable = false;
    msg.securityLevel = SecurityLevel::AuthNoPriv;
    msg.usm.engineId = kat("engine_id");
    msg.usm.engineBoots = 1;
    msg.usm.engineTime = 257;
    msg.usm.userName = "bert";
    ScopedPdu sp;
    sp.contextEngineId = kat("engine_id");
    sp.pdu = Pdu{.type = PduType::Response,
                 .requestId = 0x0a0b0c0d,
                 .varbinds = {VarBind{{1, 3, 6, 1, 2, 1, 1, 3, 0}, Value::timeTicks(123456)},
                              VarBind{{1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, 1}, Value::counter64(987654321)}}};
    msg.scopedPduData = std::move(sp);
    return msg;
}

struct AuthCase {
    const char * prefix; // KAT file key prefix
    usm::AuthProtocol proto;
};
constexpr AuthCase authCases[] = {
    {"md5", usm::AuthProtocol::Md5},       {"sha1", usm::AuthProtocol::Sha1},     {"sha224", usm::AuthProtocol::Sha224},
    {"sha256", usm::AuthProtocol::Sha256}, {"sha384", usm::AuthProtocol::Sha384}, {"sha512", usm::AuthProtocol::Sha512},
};

} // namespace

class TestV3 : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() {
        const QString path = QFINDTESTDATA("data/rfc3414_usm_kats.txt");
        QVERIFY2(!path.isEmpty(), "rfc3414_usm_kats.txt not found");
        QFile f(path);
        QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Text));
        while (!f.atEnd()) {
            const QByteArray line = f.readLine().trimmed();
            if (line.isEmpty() || line.startsWith('#'))
                continue;
            const auto eq = line.indexOf('=');
            if (eq < 0)
                continue;
            g_kats.insert(QString::fromLatin1(line.left(eq).trimmed()),
                          QByteArray::fromHex(line.mid(eq + 1).trimmed()));
        }
        QVERIFY(g_kats.contains(QStringLiteral("engine_id")));
    }

    // ---- key localization against the RFC 3414 KAT file -------------------- //

    void katPasswordToKey() {
        const QByteArray engineId = kat("engine_id");
        for (const auto & c : authCases) {
            for (const char * pw : {"maplesyrup", "newsyrup"}) {
                const QByteArray kuName =
                    QStringLiteral("%1.%2.ku").arg(QLatin1StringView(c.prefix), QLatin1StringView(pw)).toLatin1();
                const QByteArray kulName =
                    QStringLiteral("%1.%2.kul").arg(QLatin1StringView(c.prefix), QLatin1StringView(pw)).toLatin1();
                if (g_kats.contains(QString::fromLatin1(kulName))) {
                    QCOMPARE(usm::localizedKeyFromPassword(pw, engineId, c.proto).toHex(),
                             kat(kulName.constData()).toHex());
                }
                if (g_kats.contains(QString::fromLatin1(kuName))) {
                    QCOMPARE(usm::passwordToKu(pw, c.proto).toHex(), kat(kuName.constData()).toHex());
                    QCOMPARE(usm::localizeKey(kat(kuName.constData()), engineId, c.proto).toHex(),
                             kat(QStringLiteral("%1.%2.kul")
                                     .arg(QLatin1StringView(c.prefix), QLatin1StringView(pw))
                                     .toLatin1()
                                     .constData())
                                 .toHex());
                }
            }
            // Key/MAC length table sanity.
            QCOMPARE(usm::passwordToKu("maplesyrup", c.proto).size(), usm::keyLength(c.proto));
            QVERIFY(usm::macLength(c.proto) <= usm::keyLength(c.proto));
        }
        QCOMPARE(usm::passwordToKu("x", usm::AuthProtocol::None), QByteArray());
        QCOMPARE(usm::passwordToKu("", usm::AuthProtocol::Md5), QByteArray());
    }

    // ---- v3 envelope ---------------------------------------------------------- //

    void envelopeKnownAnswer() {
        // Must match the discovery-probe vector validated against pysnmp's
        // SNMPv3Message schema decode (see test_message.cpp peekMsgId test).
        const auto expected = QByteArray::fromHex("303e020103"
                                                  "30110204210d4b7a020300ffe3040104020103"
                                                  "0410300e0400020100020100040004000400"
                                                  "301404000400a00e02040a0b0c0d0201000201003000");
        const V3Message probe = discoveryProbe();
        auto encoded = probe.encode();
        QVERIFY2(encoded.has_value(), qPrintable(encoded ? QString() : encoded.error().text()));
        QCOMPARE(encoded->toHex(), expected.toHex());

        auto decoded = V3Message::decode(*encoded);
        QVERIFY2(decoded.has_value(), qPrintable(decoded ? QString() : decoded.error().text()));
        QCOMPARE(*decoded, probe);
        QCOMPARE(decoded->requestId().value(), 0x0a0b0c0d);
        QVERIFY(!decoded->isEncrypted());
        QCOMPARE(peekMsgId(*encoded).value(), qint32(0x210d4b7a));
    }

    void envelopeValidation() {
        V3Message bad = discoveryProbe();
        bad.msgMaxSize = 100; // < 484
        QVERIFY(!bad.encode().has_value());

        bad = discoveryProbe();
        bad.msgId = -1;
        QVERIFY(!bad.encode().has_value());

        bad = discoveryProbe();
        bad.scopedPdu()->pdu.type = PduType::TrapV1;
        QVERIFY(!bad.encode().has_value());

        // privFlag without authFlag is rejected on decode (RFC 3412 §7.2.5).
        auto bytes = discoveryProbe().encode().value();
        const auto flagsPos = bytes.indexOf(QByteArray::fromHex("040104"));
        QVERIFY(flagsPos > 0);
        bytes[flagsPos + 2] = 0x06; // priv|reportable, no auth
        QVERIFY(!V3Message::decode(bytes).has_value());

        // Encrypted alternative requires authPriv.
        bad = discoveryProbe();
        bad.scopedPduData = QByteArray("ciphertext");
        QVERIFY(!bad.encode().has_value());
    }

    void acceptsIndefiniteLengthV3OnReceive() {
        // DEV-2 (FINAL): liberal receive applies to v3 wrappers and the
        // nested USM BER document alike; emission stays definite-length.
        const auto definite = discoveryProbe().encode().value();
        const auto expected = V3Message::decode(definite).value();

        const QByteArray outerIndef = QByteArray::fromHex("3080") + definite.mid(2) + QByteArray::fromHex("0000");
        auto r1 = V3Message::decode(outerIndef);
        QVERIFY2(r1.has_value(), qPrintable(r1 ? QString() : r1.error().text()));
        QCOMPARE(*r1, expected);
        QCOMPARE(peekMsgId(outerIndef).value(), qint32(0x210d4b7a));

        // UsmSecurityParameters SEQUENCE in indefinite form, inside the
        // primitive msgSecurityParameters OCTET STRING.
        const auto usmIndef = QByteArray::fromHex("3040020103"
                                                  "30110204210d4b7a020300ffe3040104020103"
                                                  "041230800400020100020100040004000400 0000"
                                                  "301404000400a00e02040a0b0c0d0201000201003000");
        auto r2 = V3Message::decode(usmIndef);
        QVERIFY2(r2.has_value(), qPrintable(r2 ? QString() : r2.error().text()));
        QCOMPARE(*r2, expected);

        QCOMPARE(r1->encode().value(), definite); // emission is canonical definite form
    }

    // ---- RFC 3414 §3.2 per-stage negative coverage (USM-2 alignment) ------------ //

    void rejectsMalformedUsmDocument() {
        // Valid envelope, garbage where UsmSecurityParameters should be:
        // §3.2 step 1 parse-error path at primitive level.
        V3Message msg = discoveryProbe();
        auto bytes = msg.encode().value();
        // The probe's USM blob is 04 10 30 0e ...: corrupt the inner SEQUENCE tag.
        const auto pos = bytes.indexOf(QByteArray::fromHex("0410300e"));
        QVERIFY(pos > 0);
        bytes[pos + 2] = '\x04'; // SEQUENCE -> OCTET STRING: wrong shape
        auto r = V3Message::decode(bytes);
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind(), Error::Kind::Ber);
    }

    void decryptRejectsBadCiphertextShapes() {
        if (!crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        const auto key = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Md5);

        // §3.2 step 8 decryption-error paths, before any cipher runs:
        // DES ciphertext not a block multiple...
        if (crypto::desCbcStatus().available) {
            auto r = usm::decryptScopedPdu(QByteArray(13, 'x'), key, 1, 2, QByteArray(8, 's'), usm::PrivProtocol::Des);
            QVERIFY(!r.has_value());
            QVERIFY(r.error().text().contains(QStringLiteral("multiple of 8")));
        }
        // ...and privacy parameters of the wrong length (both protocols).
        for (auto proto : {usm::PrivProtocol::Des, usm::PrivProtocol::Aes128}) {
            auto r = usm::decryptScopedPdu(QByteArray(16, 'x'), key, 1, 2, QByteArray(7, 's'), proto);
            QVERIFY(!r.has_value());
            QVERIFY(r.error().text().contains(QStringLiteral("8 octets")));
        }
    }

    // ---- authentication --------------------------------------------------------- //

    void signAndVerifyAllProtocols_data() {
        QTest::addColumn<int>("protoInt");
        for (const auto & c : authCases)
            QTest::newRow(c.prefix) << static_cast<int>(c.proto);
    }

    void signAndVerifyAllProtocols() {
        QFETCH(int, protoInt);
        const auto proto = static_cast<usm::AuthProtocol>(protoInt);
        const QByteArray key = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), proto);
        const QByteArray wrongKey = usm::localizedKeyFromPassword("newsyrup", kat("engine_id"), proto);

        auto signedBytes = usm::encodeSigned(sampleAuthMessage(), key, proto);
        QVERIFY2(signedBytes.has_value(), qPrintable(signedBytes ? QString() : signedBytes.error().text()));

        // The MAC field carries macLength(proto) non-zero octets.
        auto decoded = V3Message::decode(*signedBytes);
        QVERIFY(decoded.has_value());
        QCOMPARE(decoded->usm.authParams.size(), usm::macLength(proto));
        QVERIFY(decoded->usm.authParams != QByteArray(usm::macLength(proto), '\0'));

        QVERIFY(usm::verify(*signedBytes, key, proto).has_value());
        QVERIFY(!usm::verify(*signedBytes, wrongKey, proto).has_value());

        // Any single bit flip breaks authentication — header, USM field, payload.
        for (const qsizetype pos : {qsizetype(4), signedBytes->size() / 2, signedBytes->size() - 1}) {
            QByteArray tampered = *signedBytes;
            tampered[pos] = static_cast<char>(tampered[pos] ^ 0x01);
            QVERIFY2(!usm::verify(tampered, key, proto).has_value(),
                     qPrintable(QStringLiteral("tamper at %1 went undetected").arg(pos)));
        }
    }

    void verifyRejectsMacLengthMismatch() {
        const auto md5Key = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Md5);
        const auto shaKey = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Sha224);
        auto signedBytes = usm::encodeSigned(sampleAuthMessage(), md5Key, usm::AuthProtocol::Md5);
        QVERIFY(signedBytes.has_value());
        // 12-octet field, but SHA-224 expects 16: must fail before comparing.
        auto r = usm::verify(*signedBytes, shaKey, usm::AuthProtocol::Sha224);
        QVERIFY(!r.has_value());
        QVERIFY(r.error().text().contains(QStringLiteral("expected 16")));
    }

    void signRejectsBadInputs() {
        const auto key = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Sha1);
        QVERIFY(!usm::encodeSigned(sampleAuthMessage(), key, usm::AuthProtocol::None).has_value());
        QVERIFY(!usm::encodeSigned(sampleAuthMessage(), QByteArray("short"), usm::AuthProtocol::Sha1).has_value());
        V3Message noAuth = sampleAuthMessage();
        noAuth.securityLevel = SecurityLevel::NoAuthNoPriv;
        QVERIFY(!usm::encodeSigned(noAuth, key, usm::AuthProtocol::Sha1).has_value());
    }

    // ---- privacy ------------------------------------------------------------------ //

    void aesAuthPrivRoundTrip() {
        if (!crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        QVERIFY2(crypto::aes128CfbStatus().available, qPrintable(crypto::aes128CfbStatus().detail));

        const auto authKey = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Sha1);
        const auto privKey = authKey; // first 16 octets used

        V3Message msg = sampleAuthMessage();
        const ScopedPdu original = *msg.scopedPdu();
        msg.securityLevel = SecurityLevel::AuthPriv;

        quint64 saltCounter = 0x1122334455667788ULL;
        auto enc = usm::encryptInMessage(msg, privKey, usm::PrivProtocol::Aes128, saltCounter);
        QCOMPARE(saltCounter, 0x1122334455667789ULL); // consumed + incremented
        QVERIFY2(enc.has_value(), qPrintable(enc ? QString() : enc.error().text()));
        QVERIFY(msg.isEncrypted());
        QCOMPARE(msg.usm.privParams.size(), 8);

        auto wireBytes = usm::encodeSigned(msg, authKey, usm::AuthProtocol::Sha1);
        QVERIFY(wireBytes.has_value());

        // Receiver: decode envelope -> verify -> decrypt -> inspect PDU.
        auto received = V3Message::decode(*wireBytes);
        QVERIFY(received.has_value());
        QVERIFY(received->isEncrypted());
        QVERIFY(!received->requestId().has_value()); // hidden until decrypt
        QVERIFY(usm::verify(*wireBytes, authKey, usm::AuthProtocol::Sha1).has_value());
        auto dec = usm::decryptInMessage(*received, privKey, usm::PrivProtocol::Aes128);
        QVERIFY2(dec.has_value(), qPrintable(dec ? QString() : dec.error().text()));
        QCOMPARE(*received->scopedPdu(), original);

        // Wrong key produces garbage that cannot parse as a ScopedPDU.
        auto received2 = V3Message::decode(*wireBytes);
        const auto wrongKey = usm::localizedKeyFromPassword("newsyrup", kat("engine_id"), usm::AuthProtocol::Sha1);
        QVERIFY(!usm::decryptInMessage(*received2, wrongKey, usm::PrivProtocol::Aes128).has_value());
    }

    void desAuthPrivRoundTrip() {
        if (!crypto::privacyCompiled)
            QSKIP("built without QSNMP_WITH_PRIVACY");
        if (!crypto::desCbcStatus().available)
            QSKIP("DES-CBC unavailable (OpenSSL legacy provider not loaded)");

        const auto key = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), usm::AuthProtocol::Md5);
        QCOMPARE(key.size(), 16); // DES key + pre-IV

        V3Message msg = sampleAuthMessage();
        msg.securityLevel = SecurityLevel::AuthPriv;
        const ScopedPdu original = *msg.scopedPdu();

        quint64 saltCounter = 42;
        auto enc = usm::encryptInMessage(msg, key, usm::PrivProtocol::Des, saltCounter);
        QCOMPARE(saltCounter, quint64{43}); // consumed + incremented
        QVERIFY2(enc.has_value(), qPrintable(enc ? QString() : enc.error().text()));
        QCOMPARE(std::get<QByteArray>(msg.scopedPduData).size() % 8, 0); // padded to block size

        auto wireBytes = usm::encodeSigned(msg, key, usm::AuthProtocol::Md5);
        QVERIFY(wireBytes.has_value());
        auto received = V3Message::decode(*wireBytes);
        QVERIFY(received.has_value());
        QVERIFY(usm::verify(*wireBytes, key, usm::AuthProtocol::Md5).has_value());
        auto dec = usm::decryptInMessage(*received, key, usm::PrivProtocol::Des);
        QVERIFY2(dec.has_value(), qPrintable(dec ? QString() : dec.error().text()));
        QCOMPARE(*received->scopedPdu(), original); // pad tolerated, content intact
    }

    // ---- pysnmp-produced messages (cross-implementation evidence) --------------- //

    void verifyAndDecryptPysnmpMessages_data() {
        QTest::addColumn<QString>("vectorName");
        QTest::addColumn<int>("authProto");
        QTest::addColumn<int>("privProto"); // -1 = authNoPriv
        QTest::addColumn<QByteArray>("userName");
        QTest::newRow("authNoPriv sha1") << QStringLiteral("v3_authnopriv_sha1") << int(usm::AuthProtocol::Sha1) << -1
                                         << QByteArray("bert");
        QTest::newRow("authPriv sha1+aes") << QStringLiteral("v3_authpriv_sha1_aes") << int(usm::AuthProtocol::Sha1)
                                           << int(usm::PrivProtocol::Aes128) << QByteArray("bert");
        QTest::newRow("authPriv md5+des") << QStringLiteral("v3_authpriv_md5_des") << int(usm::AuthProtocol::Md5)
                                          << int(usm::PrivProtocol::Des) << QByteArray("kate");
        QTest::newRow("authPriv sha512+aes")
            << QStringLiteral("v3_authpriv_sha512_aes") << int(usm::AuthProtocol::Sha512)
            << int(usm::PrivProtocol::Aes128) << QByteArray("sam");
    }

    void verifyAndDecryptPysnmpMessages() {
        QFETCH(QString, vectorName);
        QFETCH(int, authProto);
        QFETCH(int, privProto);
        QFETCH(QByteArray, userName);
        const auto proto = static_cast<usm::AuthProtocol>(authProto);

        const QString path = QFINDTESTDATA("data/v3_pysnmp_vectors.txt");
        QVERIFY(!path.isEmpty());
        QFile f(path);
        QVERIFY(f.open(QIODevice::ReadOnly | QIODevice::Text));
        QByteArray datagram;
        while (!f.atEnd()) {
            const QByteArray line = f.readLine().trimmed();
            if (line.startsWith(vectorName.toLatin1() + " ="))
                datagram = QByteArray::fromHex(line.mid(line.indexOf('=') + 1).trimmed());
        }
        QVERIFY2(!datagram.isEmpty(), "vector not found in v3_pysnmp_vectors.txt");

        // Envelope decodes; header fields match the generator's parameters.
        auto msg = V3Message::decode(datagram);
        QVERIFY2(msg.has_value(), qPrintable(msg ? QString() : msg.error().text()));
        QCOMPARE(msg->usm.userName, userName);
        QCOMPARE(msg->usm.engineId, kat("engine_id"));
        QCOMPARE(msg->securityModel, 3);
        QCOMPARE(msg->securityLevel, privProto < 0 ? SecurityLevel::AuthNoPriv : SecurityLevel::AuthPriv);
        QCOMPARE(peekMsgId(datagram).value(), msg->msgId);

        // pysnmp's HMAC verifies with the RFC 3414 A.2-derived key.
        const QByteArray authKey = usm::localizedKeyFromPassword("maplesyrup", kat("engine_id"), proto);
        auto verdict = usm::verify(datagram, authKey, proto);
        QVERIFY2(verdict.has_value(), qPrintable(verdict ? QString() : verdict.error().text()));
        // ...and a tampered copy does not.
        QByteArray tampered = datagram;
        tampered[tampered.size() - 1] = static_cast<char>(tampered[tampered.size() - 1] ^ 0x01);
        QVERIFY(!usm::verify(tampered, authKey, proto).has_value());

        if (privProto < 0) {
            QVERIFY(!msg->isEncrypted());
        } else {
            if (!crypto::privacyCompiled)
                QSKIP("built without QSNMP_WITH_PRIVACY");
            const auto priv = static_cast<usm::PrivProtocol>(privProto);
            if (priv == usm::PrivProtocol::Des && !crypto::desCbcStatus().available)
                QSKIP("DES-CBC unavailable (OpenSSL legacy provider not loaded)");
            QVERIFY(msg->isEncrypted());
            auto dec = usm::decryptInMessage(*msg, authKey, priv);
            QVERIFY2(dec.has_value(), qPrintable(dec ? QString() : dec.error().text()));
        }

        // Whether it arrived in plaintext or was just decrypted: the inner
        // PDU must be the generator's GetRequest.
        const ScopedPdu * sp = msg->scopedPdu();
        QVERIFY(sp);
        QCOMPARE(sp->contextEngineId, kat("engine_id"));
        QCOMPARE(sp->pdu.type, PduType::GetRequest);
        QCOMPARE(sp->pdu.requestId, 0x0a0b0c0d);
        QCOMPARE(sp->pdu.varbinds.size(), 1);
        QCOMPARE(sp->pdu.varbinds[0].oid.toString(), QStringLiteral("1.3.6.1.2.1.1.1.0"));
        QVERIFY(sp->pdu.varbinds[0].value.isNull());
    }

    // ---- usmStats mapping ------------------------------------------------------------//

    void usmStatOids() {
        using usm::UsmStat;
        QCOMPARE(usm::usmStatsOid(UsmStat::UnknownEngineIds).toString(), QStringLiteral("1.3.6.1.6.3.15.1.1.4.0"));
        for (int i = 0; i < 6; ++i) {
            const auto stat = static_cast<UsmStat>(i);
            QCOMPARE(usm::usmStatFromOid(usm::usmStatsOid(stat)).value(), stat);
            QCOMPARE(usm::usmStatFromOid(usm::usmStatsOid(stat).parent()).value(), stat); // without .0
        }
        QVERIFY(!usm::usmStatFromOid(Oid{1, 3, 6, 1, 6, 3, 15, 1, 1}).has_value());
        QVERIFY(!usm::usmStatFromOid(Oid{1, 3, 6, 1, 6, 3, 15, 1, 1, 7, 0}).has_value());
        QVERIFY(!usm::usmStatFromOid(Oid{1, 3, 6, 1, 2, 1, 1, 1, 0}).has_value());
    }
};

QTEST_GUILESS_MAIN(TestV3)
#include "test_v3.moc"
