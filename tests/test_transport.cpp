// Transport layer tests: datagram listener (push + pull), request-id
// correlation under concurrent in-flight requests, timeout/retransmission,
// stale/duplicate/wrong-source dropping, cancellation.
//
// Test wire format (the transport is codec-agnostic): payload = 4-byte
// big-endian request-id followed by an arbitrary body.
#include <QtTest/QtTest>

#include <QElapsedTimer>
#include <QNetworkDatagram>
#include <QUdpSocket>
#include <QtEndian>

#include <array>
#include <chrono>
#include <thread>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>
#include <qsnmp/transport.hpp>

using namespace std::chrono_literals;
using qsnmp::Endpoint;
using qsnmp::QSnmpDatagramListener;
using qsnmp::QSnmpRetryPolicy;
using qsnmp::QSnmpTransport;
using qsnmp::QSnmpTransportError;
using qsnmp::TransportErrorKind;
using QtCoroutine::QTask;
using QtCoroutine::waitFor;

namespace {

QByteArray makePayload(qint32 id, QByteArrayView body = {}) {
    QByteArray out(sizeof(qint32), Qt::Uninitialized);
    qToBigEndian(id, out.data());
    out += body;
    return out;
}

std::optional<qint32> peekId(QByteArrayView view) {
    if (view.size() < qsizetype(sizeof(qint32)))
        return std::nullopt;
    return qFromBigEndian<qint32>(view.constData());
}

QSnmpTransport makeTransport() {
    return QSnmpTransport(peekId);
}

// A scripted fake peer: binds a loopback socket and runs `behavior` for
// every received datagram.
class FakeResponder {
public:
    using Behavior = std::function<void(QUdpSocket &, const QNetworkDatagram &)>;

    explicit FakeResponder(Behavior behavior)
        : m_behavior(std::move(behavior)) {
        const bool ok = m_socket.bind(QHostAddress::LocalHost, 0);
        Q_ASSERT(ok);
        QObject::connect(&m_socket, &QUdpSocket::readyRead, &m_socket, [this] {
            while (m_socket.hasPendingDatagrams()) {
                const QNetworkDatagram d = m_socket.receiveDatagram();
                ++m_received;
                if (m_behavior)
                    m_behavior(m_socket, d);
            }
        });
    }

    Endpoint endpoint() const {
        return {QHostAddress(QHostAddress::LocalHost), m_socket.localPort()};
    }

    int received() const {
        return m_received;
    }

private:
    QUdpSocket m_socket;
    Behavior m_behavior;
    int m_received = 0;
};

FakeResponder::Behavior echo(QByteArrayView suffix = "/RESP") {
    return [suffix = suffix.toByteArray()](QUdpSocket & s, const QNetworkDatagram & d) {
        s.writeDatagram(d.data() + suffix, d.senderAddress(), d.senderPort());
    };
}

} // namespace

class TestTransport : public QObject {
    Q_OBJECT

private slots:
    // ---- listener -------------------------------------------------

    void listenerPullBuffersBursts() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());

        QUdpSocket sender;
        for (int i = 0; i < 5; ++i)
            sender.writeDatagram("msg" + QByteArray::number(i), QHostAddress::LocalHost, listener.localPort());

        // All five must come out in order even though they arrived in a
        // burst long before (and between) the next() calls.
        for (int i = 0; i < 5; ++i) {
            auto d = waitFor(listener.next());
            QVERIFY(d.has_value());
            QCOMPARE(d->data(), "msg" + QByteArray::number(i));
        }
        QCOMPARE(listener.buffered(), 0);
    }

    void listenerPushHandler() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());

        QList<QByteArray> seen;
        listener.setDatagramHandler([&seen](const QNetworkDatagram & d) { seen.append(d.data()); });

        QUdpSocket sender;
        for (int i = 0; i < 3; ++i)
            sender.writeDatagram("push" + QByteArray::number(i), QHostAddress::LocalHost, listener.localPort());

        QTRY_COMPARE(seen.size(), 3);
        QCOMPARE(seen[0], QByteArray("push0"));
        QCOMPARE(seen[2], QByteArray("push2"));
    }

    void listenerHandlerFlushesBuffered() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());

        QUdpSocket sender;
        sender.writeDatagram("early", QHostAddress::LocalHost, listener.localPort());
        QTRY_COMPARE(listener.buffered(), 1);

        QList<QByteArray> seen;
        listener.setDatagramHandler([&seen](const QNetworkDatagram & d) { seen.append(d.data()); });
        QCOMPARE(seen.size(), 1); // flushed synchronously on attach
        QCOMPARE(seen[0], QByteArray("early"));
    }

    void listenerBufferLimitDropsOldest() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());
        listener.setBufferLimit(3);
        QCOMPARE(listener.bufferLimit(), 3);

        QUdpSocket sender;
        for (int i = 0; i < 5; ++i)
            sender.writeDatagram("cap" + QByteArray::number(i), QHostAddress::LocalHost, listener.localPort());

        // 5 arrived, cap 3: the two oldest are dropped, the rest in order.
        QTRY_COMPARE(listener.buffered(), 3);
        QCOMPARE(listener.droppedDatagrams(), quint64(2));
        for (int i = 2; i < 5; ++i) {
            auto d = waitFor(listener.next());
            QVERIFY(d.has_value());
            QCOMPARE(d->data(), "cap" + QByteArray::number(i));
        }
    }

    void listenerNextCancellable() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());

        std::stop_source stop;
        QTimer::singleShot(30, [&stop] { stop.request_stop(); });
        auto d = waitFor(listener.next(stop.get_token()));
        QVERIFY(!d.has_value());
        QVERIFY(d.error().wasStopped());
    }

    void listenerSendsFromBoundPort() {
        QSnmpDatagramListener replier;
        QSnmpDatagramListener receiver;
        QVERIFY(replier.bind(QHostAddress::LocalHost).has_value());
        QVERIFY(receiver.bind(QHostAddress::LocalHost).has_value());

        QVERIFY(replier.send("hello", {QHostAddress(QHostAddress::LocalHost), receiver.localPort()}) > 0);
        auto d = waitFor(receiver.next());
        QVERIFY(d.has_value());
        QCOMPARE(d->data(), QByteArray("hello"));
        // The agent/inform-ack guarantee: replies originate from the bound port.
        QCOMPARE(d->senderPort(), replier.localPort());
    }

    void listenerRejectsOversizedSend() {
        QSnmpDatagramListener listener;
        QVERIFY(listener.bind(QHostAddress::LocalHost).has_value());
        QCOMPARE(listener.send(QByteArray(qsnmp::maxDatagramSize + 1, 'x'), {QHostAddress(QHostAddress::LocalHost), 1}),
                 qint64(-1));
    }

    // ---- transport: correlation -----------------------------------

    void correlatesConcurrentRequestsOutOfOrder() {
        // The responder hoards the first three requests, then answers them
        // in reverse order — each task must still get *its* response.
        struct Held {
            QHostAddress addr;
            quint16 port;
            QByteArray data;
        };
        QList<Held> held;
        FakeResponder responder([&held](QUdpSocket & s, const QNetworkDatagram & d) {
            held.append({d.senderAddress(), quint16(d.senderPort()), d.data()});
            if (held.size() == 3) {
                for (qsizetype i = held.size() - 1; i >= 0; --i)
                    s.writeDatagram(held[i].data + "/RESP", held[i].addr, held[i].port);
            }
        });

        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const QSnmpRetryPolicy policy{2s, 0};
        const qint32 ids[3] = {transport.allocateRequestId(), transport.allocateRequestId(),
                               transport.allocateRequestId()};
        auto t0 = transport.sendRequest(makePayload(ids[0], "REQ0"), responder.endpoint(), ids[0], policy);
        auto t1 = transport.sendRequest(makePayload(ids[1], "REQ1"), responder.endpoint(), ids[1], policy);
        auto t2 = transport.sendRequest(makePayload(ids[2], "REQ2"), responder.endpoint(), ids[2], policy);
        QCOMPARE(transport.pendingCount(), 3);

        const auto r0 = waitFor(t0);
        const auto r1 = waitFor(t1);
        const auto r2 = waitFor(t2);
        QVERIFY(r0.has_value());
        QVERIFY(r1.has_value());
        QVERIFY(r2.has_value());
        QCOMPARE(*r0, makePayload(ids[0], "REQ0/RESP"));
        QCOMPARE(*r1, makePayload(ids[1], "REQ1/RESP"));
        QCOMPARE(*r2, makePayload(ids[2], "REQ2/RESP"));
        QCOMPARE(transport.pendingCount(), 0);
        QCOMPARE(transport.stats().matched, quint64(3));
        QCOMPARE(transport.stats().retransmissions, quint64(0));
    }

    void timesOutAfterAllAttempts() {
        FakeResponder silent(nullptr);
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        QElapsedTimer clock;
        clock.start();
        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), silent.endpoint(), id, {50ms, 2}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Timeout);
        QCOMPARE(r.error().attempts, 3);
        QVERIFY2(clock.elapsed() >= 140, qPrintable(QString::number(clock.elapsed())));
        QCOMPARE(transport.stats().sent, quint64(3));
        QCOMPARE(transport.stats().retransmissions, quint64(2));
        QTRY_COMPARE(silent.received(), 3);
        QCOMPARE(transport.pendingCount(), 0);
    }

    void retransmissionSucceeds() {
        // Answers only the second datagram it sees — attempt 1 times out,
        // attempt 2 is answered.
        FakeResponder responder([n = 0](QUdpSocket & s, const QNetworkDatagram & d) mutable {
            if (++n == 2)
                s.writeDatagram(d.data() + "/RESP", d.senderAddress(), d.senderPort());
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id, "Q"), responder.endpoint(), id, {60ms, 3}));
        QVERIFY(r.has_value());
        QCOMPARE(*r, makePayload(id, "Q/RESP"));
        QCOMPARE(transport.stats().retransmissions, quint64(1));
        QCOMPARE(transport.stats().matched, quint64(1));
    }

    void duplicateResponseDropped() {
        FakeResponder responder([](QUdpSocket & s, const QNetworkDatagram & d) {
            s.writeDatagram(d.data() + "/RESP", d.senderAddress(), d.senderPort());
            s.writeDatagram(d.data() + "/RESP", d.senderAddress(), d.senderPort()); // duplicate
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), responder.endpoint(), id, {1s, 0}));
        QVERIFY(r.has_value());
        QTRY_COMPARE(transport.stats().droppedUnmatched, quint64(1));
        QCOMPARE(transport.stats().matched, quint64(1));
    }

    void wrongRequestIdIgnored() {
        FakeResponder responder([](QUdpSocket & s, const QNetworkDatagram & d) {
            const auto id = peekId(QByteArrayView{d.data()});
            s.writeDatagram(makePayload(*id + 1, "BOGUS"), d.senderAddress(), d.senderPort());
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), responder.endpoint(), id, {40ms, 0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Timeout);
        QVERIFY(transport.stats().droppedUnmatched >= 1);
    }

    void wrongSourceDropped() {
        // Correct request-id, but the reply comes from a different socket
        // (different source port) — must be rejected as spoofed/stale.
        auto rogue = std::make_unique<QUdpSocket>();
        QVERIFY(rogue->bind(QHostAddress::LocalHost, 0));
        FakeResponder responder([&rogue](QUdpSocket &, const QNetworkDatagram & d) {
            rogue->writeDatagram(d.data() + "/RESP", d.senderAddress(), d.senderPort());
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), responder.endpoint(), id, {40ms, 0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Timeout);
        QVERIFY(transport.stats().droppedWrongSource >= 1);
        QCOMPARE(transport.stats().matched, quint64(0));
    }

    void responseFilterRejectsWithoutConsuming() {
        // A correlated, source-verified datagram rejected by the filter
        // must not complete the request: the entry stays armed and the
        // next (accepted) datagram wins.
        FakeResponder responder([](QUdpSocket & s, const QNetworkDatagram & d) {
            s.writeDatagram(d.data() + "/BAD", d.senderAddress(), d.senderPort());
            s.writeDatagram(d.data() + "/GOOD", d.senderAddress(), d.senderPort());
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), responder.endpoint(), id, {1s, 0}, {},
                                                     [](const QByteArray & data) { return !data.endsWith("/BAD"); }));
        QVERIFY(r.has_value());
        QVERIFY(r->endsWith("/GOOD"));
        QCOMPARE(transport.stats().droppedFiltered, quint64(1));
        QCOMPARE(transport.stats().matched, quint64(1));
        QCOMPARE(transport.pendingCount(), 0);
    }

    void garbageDatagramIgnored() {
        // Something that the peek can't parse at all (3 bytes).
        FakeResponder responder([](QUdpSocket & s, const QNetworkDatagram & d) {
            s.writeDatagram(QByteArrayLiteral("xy"), d.senderAddress(), d.senderPort());
        });
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        const auto r = waitFor(transport.sendRequest(makePayload(id), responder.endpoint(), id, {40ms, 0}));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Timeout);
        QVERIFY(transport.stats().droppedUnmatched >= 1);
    }

    // ---- transport: cancellation and argument errors ---------------

    void cancellationIsPrompt() {
        FakeResponder silent(nullptr);
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        std::stop_source stop;
        QTimer::singleShot(30, [&stop] { stop.request_stop(); });

        QElapsedTimer clock;
        clock.start();
        const qint32 id = transport.allocateRequestId();
        const auto r =
            waitFor(transport.sendRequest(makePayload(id), silent.endpoint(), id, {10s, 0}, stop.get_token()));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Cancelled);
        QVERIFY2(clock.elapsed() < 5000, qPrintable(QString::number(clock.elapsed())));
        QCOMPARE(transport.pendingCount(), 0); // entry deregistered promptly
    }

    void cancellationFromAnotherThread() {
        // The documented contract (README "Thread affinity", mirroring
        // QtCoroutine's): request_stop() may be called from ANY thread;
        // the resume is marshalled back to the owning thread. Exercise it
        // from a real second thread — not a timer on the owning loop —
        // so the cross-thread stop_callback → queued-resume path is what
        // actually runs (and what TSan sees in sanitizer CI). Looped with
        // varied delays so the stop lands in different suspension states:
        // before the first await, mid-await, racing the event loop.
        FakeResponder silent(nullptr);
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        constexpr std::array<int, 5> delaysMs{0, 1, 3, 10, 30};
        for (int i = 0; i < 25; ++i) {
            std::stop_source stop;
            const qint32 id = transport.allocateRequestId();
            auto task = transport.sendRequest(makePayload(id), silent.endpoint(), id, {10s, 0}, stop.get_token());

            std::thread stopper([&stop, delay = delaysMs[static_cast<std::size_t>(i) % delaysMs.size()]] {
                std::this_thread::sleep_for(std::chrono::milliseconds(delay));
                stop.request_stop();
            });
            const auto r = waitFor(task);
            stopper.join();

            QVERIFY(!r.has_value());
            QCOMPARE(r.error().kind, TransportErrorKind::Cancelled);
            QCOMPARE(transport.pendingCount(), 0); // settled cleanly on the owning thread
        }
    }

    void taskDestructionDeregisters() {
        FakeResponder silent(nullptr);
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        const qint32 id = transport.allocateRequestId();
        {
            auto task = transport.sendRequest(makePayload(id), silent.endpoint(), id, {10s, 0});
            QCOMPARE(transport.pendingCount(), 1);
            // Destroying the pending task unwinds the suspended frame.
        }
        QCOMPARE(transport.pendingCount(), 0);
    }

    void rejectsOversizedPayload() {
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());
        const auto r = waitFor(transport.sendRequest(QByteArray(qsnmp::maxDatagramSize + 1, 'x'),
                                                     {QHostAddress(QHostAddress::LocalHost), 1}, 1));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::MessageTooLarge);
        QCOMPARE(transport.stats().sent, quint64(0));
    }

    void rejectsWhenNotOpen() {
        auto transport = makeTransport();
        const auto r = waitFor(transport.sendRequest(makePayload(1), {QHostAddress(QHostAddress::LocalHost), 1}, 1));
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::NotOpen);
    }

    void rejectsDuplicateInflightId() {
        FakeResponder silent(nullptr);
        auto transport = makeTransport();
        QVERIFY(transport.open(QHostAddress::LocalHost).has_value());

        std::stop_source stop;
        auto first = transport.sendRequest(makePayload(7), silent.endpoint(), 7, {10s, 0}, stop.get_token());
        const auto dup = waitFor(transport.sendRequest(makePayload(7), silent.endpoint(), 7, {10s, 0}));
        QVERIFY(!dup.has_value());
        QCOMPARE(dup.error().kind, TransportErrorKind::DuplicateRequestId);

        stop.request_stop();
        const auto r = waitFor(first);
        QVERIFY(!r.has_value());
        QCOMPARE(r.error().kind, TransportErrorKind::Cancelled);
    }

    void allocatesUniquePositiveRequestIds() {
        auto transport = makeTransport();
        QSet<qint32> seen;
        for (int i = 0; i < 10000; ++i) {
            const qint32 id = transport.allocateRequestId();
            QVERIFY(id > 0);
            QVERIFY(!seen.contains(id));
            seen.insert(id);
        }
    }
};

QTEST_GUILESS_MAIN(TestTransport)
#include "test_transport.moc"
