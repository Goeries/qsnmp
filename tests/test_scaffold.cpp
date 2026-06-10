// Scaffold sanity: the three libraries compile together and do something.
#include <QtTest/QtTest>

#include <QtCoroutine/qtask.hpp>
#include <asn1/asn1.hpp>
#include <qsnmp/qsnmp.hpp>

namespace {

QtCoroutine::QTask<int> trivialCoroutine() {
    co_return qsnmp::version_major + 42;
}

} // namespace

class TestScaffold : public QObject {
    Q_OBJECT

private slots:
    void asn1RoundTrip() {
        const auto encoded = asn1::ber_codec::encode(std::int32_t{161});
        QVERIFY(encoded.has_value());
        const auto decoded = asn1::ber_codec::decode<std::int32_t>(*encoded);
        QVERIFY(decoded.has_value());
        QCOMPARE(*decoded, 161);
    }

    void coroutineRuns() {
        int result = 0;
        auto task = trivialCoroutine();
        task.then([&](int v) { result = v; });
        QTRY_COMPARE(result, 42);
    }
};

QTEST_GUILESS_MAIN(TestScaffold)
#include "test_scaffold.moc"
