// Tests for the SNMPv3 privacy availability probes (qsnmp/crypto.hpp).
//
// These pin the contract, not the platform: AES must be available whenever
// privacy is compiled in; DES may legitimately be missing (OpenSSL legacy
// provider is optional), but the diagnostic must then say so actionably.
#include <QtTest/QtTest>

#include <qsnmp/crypto.hpp>

using namespace qsnmp;

class TestCrypto : public QObject {
    Q_OBJECT

private slots:
    void probesAreConsistentWithBuildConfig() {
        const auto aes = crypto::aes128CfbStatus();
        const auto des = crypto::desCbcStatus();

        if constexpr (crypto::privacyCompiled) {
            // RFC 3826 AES-128-CFB lives in the default provider — if OpenSSL
            // is linked at all, it must be fetchable.
            QVERIFY2(aes.available, qPrintable(aes.detail));
            QVERIFY(aes.detail.isEmpty());

            // Single DES is allowed to be absent (legacy provider), but then
            // the message must point at the cause and the way out.
            if (!des.available) {
                QVERIFY(des.detail.contains(QStringLiteral("legacy")));
                QVERIFY(des.detail.contains(QStringLiteral("AES-128")));
            }
        } else {
            // Without OpenSSL both report unavailable, with the build-flag
            // explanation, and never pretend a cipher exists.
            QVERIFY(!aes.available);
            QVERIFY(!des.available);
            QVERIFY(aes.detail.contains(QStringLiteral("QSNMP_WITH_PRIVACY")));
            QVERIFY(des.detail.contains(QStringLiteral("QSNMP_WITH_PRIVACY")));
        }

        // operator bool mirrors .available.
        QCOMPARE(static_cast<bool>(aes), aes.available);
        QCOMPARE(static_cast<bool>(des), des.available);
    }

    void probesAreStableAcrossCalls() {
        // The lazily-created library context must not degrade on reuse.
        const auto first = crypto::desCbcStatus().available;
        for (int i = 0; i < 3; ++i)
            QCOMPARE(crypto::desCbcStatus().available, first);
        QCOMPARE(crypto::aes128CfbStatus().available, crypto::aes128CfbStatus().available);
    }
};

QTEST_GUILESS_MAIN(TestCrypto)
#include "test_crypto.moc"
