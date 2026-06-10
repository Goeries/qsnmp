// qsnmp — asynchronous SNMP Manager and Agent for Qt 6.
//
// Async UDP transport layer (task: transport + request correlation).
//
//  - QSnmpDatagramListener: shared datagram pump owning a QUdpSocket.
//    Reused by the manager transport (ephemeral port), the agent engine
//    (port 161) and the trap receiver (port 162). Push (handler callback)
//    or pull (co_await next()) consumption.
//  - QSnmpTransport: manager-side request/response correlation — multiple
//    in-flight requests demultiplexed by request-id, per-request timeout
//    and retransmission policy, cancellation via std::stop_token.
//
// This layer is codec-agnostic: it moves raw bytes. Correlation uses a
// caller-supplied "peek" that extracts the request-id from an encoded
// message; full decoding happens exactly once, above this layer.
//
// THREAD AFFINITY: everything here is single-thread-affine, mirroring the
// QTask contract (owner-side QTask operations must happen on the owning
// thread). Create and use a listener/transport — and every coroutine it
// returns — on one thread with a running event loop. There is no internal
// locking; use one transport per thread. Inputs from other threads (e.g.
// request_stop() on a std::stop_source) are safe; QtCoroutine marshals
// the resume back to the owning thread.
//
// LIFETIME: a listener/transport must outlive every coroutine it returned.
// To shut down: request_stop() the tokens, let the tasks settle, then
// destroy. Destroying a pending QTask is also safe (frame destruction
// deregisters the request), but the transport itself must still be alive
// at that point.
#pragma once

#include <chrono>
#include <cstdint>
#include <expected>
#include <functional>
#include <limits>
#include <optional>
#include <stop_token>
#include <utility>

#include <QtCore/QHash>
#include <QtCore/QQueue>
#include <QtCore/QRandomGenerator>
#include <QtCore/QScopeGuard>
#include <QtCore/QString>
#include <QtCore/QTimer>
#include <QtNetwork/QHostAddress>
#include <QtNetwork/QNetworkDatagram>
#include <QtNetwork/QUdpSocket>

#include <QtCoroutine/qtask.hpp>
#include <QtCoroutine/qtcoroutine.hpp>

namespace qsnmp {

// Largest payload a UDP/IPv4 datagram can carry (65535 - 20 IP - 8 UDP).
inline constexpr qsizetype maxDatagramSize = 65507;

// RFC 3417 §3.2: every SNMP entity must accept messages of at least 484
// octets. This transport accepts anything up to maxDatagramSize; the
// constant is exported for upper layers that size their replies.
inline constexpr qsizetype minimumMessageSize = 484;

struct Endpoint {
    QHostAddress address;
    quint16 port = 0;

    friend bool operator==(const Endpoint & a, const Endpoint & b) = default;

    QString toString() const {
        return QStringLiteral("%1:%2").arg(address.toString()).arg(port);
    }
};

// ------------------------------------------------------------------
// QSnmpDatagramListener — the shared datagram pump
// ------------------------------------------------------------------
//
// Owns a QUdpSocket and drains it completely on every readyRead (Qt only
// re-emits readyRead once all pending datagrams have been read, so a pump
// that reads one datagram per signal deadlocks under bursts).
//
// Two consumption modes — use exactly one at a time:
//  - push: setDatagramHandler(h). h is invoked synchronously, once per
//    datagram, on the owning thread. Used by QSnmpTransport.
//  - pull: co_await next(st). Datagrams arriving while the consumer is
//    busy (not suspended) are buffered in an internal FIFO, so none are
//    lost. Each datagram is delivered to exactly one next() call; with
//    several concurrent next() awaiters delivery order among them is
//    unspecified — intended use is a single pull-consumer per listener.
//    Used by the agent engine and the trap receiver.
//
// The FIFO is unbounded by default. Sockets exposed to untrusted traffic
// (an agent on port 161) should call setBufferLimit(): on overflow the
// OLDEST datagram is dropped (a stale request has typically already been
// retransmitted or abandoned by its manager) and droppedDatagrams() is
// incremented — the moral equivalent of snmpSilentDrops.
//
// Dual-stack note: bound to QHostAddress::Any (or AnyIPv6), IPv4 peers
// appear with IPv4-mapped IPv6 sender addresses (::ffff:192.0.2.1). The
// listener does NOT normalize; consumers doing address comparisons should
// use QHostAddress::isEqual() (tolerant by default) or bind to AnyIPv4.
class QSnmpDatagramListener {
public:
    QSnmpDatagramListener() {
        QObject::connect(&m_socket, &QUdpSocket::readyRead, &m_socket, [this] { drain(); });
        QObject::connect(&m_socket, &QUdpSocket::errorOccurred, &m_socket, [this](QAbstractSocket::SocketError e) {
            if (m_errorHandler)
                m_errorHandler(e, m_socket.errorString());
        });
    }

    QSnmpDatagramListener(const QSnmpDatagramListener &) = delete;
    QSnmpDatagramListener & operator=(const QSnmpDatagramListener &) = delete;

    // Agent: bind(Any, 161). Trap receiver: bind(Any, 162).
    // Manager transport: port 0 (ephemeral, chosen by the OS).
    std::expected<void, QString> bind(const QHostAddress & address, quint16 port = 0,
                                      QAbstractSocket::BindMode mode = QAbstractSocket::DefaultForPlatform) {
        if (!m_socket.bind(address, port, mode))
            return std::unexpected(m_socket.errorString());
        return {};
    }

    bool isBound() const {
        return m_socket.state() == QAbstractSocket::BoundState;
    }

    quint16 localPort() const {
        return m_socket.localPort();
    }

    QHostAddress localAddress() const {
        return m_socket.localAddress();
    }

    QString errorString() const {
        return m_socket.errorString();
    }

    // Closes the socket and discards buffered datagrams. Cancel any pending
    // next() (via its stop_token) before closing; a next() suspended across
    // close() only wakes on cancellation or listener destruction.
    void close() {
        m_socket.close();
        m_fifo.clear();
    }

    // Sends from THIS socket, so the source port is the bound port — agent
    // responses must originate from 161 and inform acks from 162, and the
    // manager transport's peers reply to the port this socket sent from.
    // Returns bytes sent, or -1 on failure (including payloads exceeding
    // maxDatagramSize, which are rejected without touching the socket).
    qint64 send(const QByteArray & payload, const Endpoint & to) {
        if (payload.size() > maxDatagramSize)
            return -1;
        return m_socket.writeDatagram(payload, to.address, to.port);
    }

    // Push mode. Pass nullptr to detach. Datagrams buffered in the FIFO
    // before the handler was attached are flushed to it immediately.
    void setDatagramHandler(std::function<void(const QNetworkDatagram &)> handler) {
        m_handler = std::move(handler);
        while (m_handler && !m_fifo.isEmpty())
            m_handler(m_fifo.dequeue());
    }

    // Errors are reported out-of-band; pending awaits are not interrupted
    // (a timeout or cancellation ends them).
    void setErrorHandler(std::function<void(QAbstractSocket::SocketError, const QString &)> handler) {
        m_errorHandler = std::move(handler);
    }

    // Pull mode: resolves with the next datagram — immediately if the FIFO
    // is non-empty, otherwise once one arrives. Errors are cancellation
    // states: wasStopped() (stop_token), wasDestroyed() (listener destroyed
    // mid-await). Requires isBound().
    QtCoroutine::QTask<std::expected<QNetworkDatagram, QtCoroutine::utils::AwaitCancelled>>
    next(std::stop_token st = {}) {
        Q_ASSERT_X(isBound(), "QSnmpDatagramListener::next", "bind() the listener before awaiting datagrams");
        for (;;) {
            if (!m_fifo.isEmpty())
                co_return m_fifo.dequeue();
            // The drain slot was connected before this awaitable, so on
            // readyRead it runs first and fills the FIFO; re-check on resume.
            auto r = co_await QtCoroutine::signal(&m_socket, &QUdpSocket::readyRead).cancelledBy(st).asExpected();
            if (!r)
                co_return std::unexpected(r.error());
        }
    }

    qsizetype buffered() const {
        return m_fifo.size();
    }

    // Caps the pull-mode FIFO at `maxDatagrams` (0 = unbounded, the
    // default). On overflow the oldest buffered datagram is dropped and
    // droppedDatagrams() incremented. A lowered limit takes effect on the
    // next arrival; already-buffered datagrams are not discarded.
    void setBufferLimit(qsizetype maxDatagrams) {
        m_bufferLimit = std::max<qsizetype>(0, maxDatagrams);
    }

    qsizetype bufferLimit() const {
        return m_bufferLimit;
    }

    quint64 droppedDatagrams() const {
        return m_dropped;
    }

    // Escape hatch for socket-level tuning (receive buffer size, multicast
    // membership, TTL...). Do not read datagrams from it directly.
    QUdpSocket & socket() {
        return m_socket;
    }

private:
    void drain() {
        while (m_socket.hasPendingDatagrams()) {
            QNetworkDatagram d = m_socket.receiveDatagram();
            if (!d.isValid())
                break;
            if (m_handler) {
                m_handler(d);
            } else {
                m_fifo.enqueue(std::move(d));
                while (m_bufferLimit > 0 && m_fifo.size() > m_bufferLimit) {
                    m_fifo.dequeue(); // drop-oldest
                    ++m_dropped;
                }
            }
        }
    }

    QUdpSocket m_socket;
    QQueue<QNetworkDatagram> m_fifo;
    qsizetype m_bufferLimit = 0; // 0 = unbounded
    quint64 m_dropped = 0;
    std::function<void(const QNetworkDatagram &)> m_handler;
    std::function<void(QAbstractSocket::SocketError, const QString &)> m_errorHandler;
};

// ------------------------------------------------------------------
// QSnmpTransport — request/response correlation for the manager side
// ------------------------------------------------------------------

struct QSnmpRetryPolicy {
    // Per-attempt response timeout.
    std::chrono::milliseconds timeout{1000};
    // Retransmissions after the initial send; total attempts = retries + 1.
    int retries = 3;
};

enum class TransportErrorKind : quint8 {
    Timeout,            // no response after all attempts
    Cancelled,          // stop_token triggered
    NetworkError,       // socket-level send failure
    MessageTooLarge,    // payload exceeds maxDatagramSize
    NotOpen,            // open() not called or bind failed
    DuplicateRequestId, // a request with this id is already in flight
};

struct QSnmpTransportError {
    TransportErrorKind kind{};
    QString detail;
    int attempts = 0; // attempts performed before the error
};

struct QSnmpTransportStats {
    quint64 sent = 0;               // datagrams sent, including retransmissions
    quint64 retransmissions = 0;    // sends after the first attempt
    quint64 sendFailures = 0;       // writeDatagram failures
    quint64 matched = 0;            // responses delivered to a pending request
    quint64 droppedUnmatched = 0;   // no request-id / unknown id / late duplicate
    quint64 droppedWrongSource = 0; // correct id but unexpected source endpoint
    quint64 droppedFiltered = 0;    // rejected by the request's response filter
};

// Correlates responses to in-flight requests by a correlation id.
// Codec-agnostic: construct it with a peek function that extracts the id
// from raw message bytes (the SNMP message layer provides a cheap shallow
// parse). The transport assumes nothing about what the id means — for
// v1/v2c it is the PDU request-id; an SNMPv3 transport supplies a peek
// that reads msgID from the message header instead. The peek must return
// nullopt — and never throw — for anything it cannot parse (garbage,
// v1 Trap-PDUs, truncated datagrams).
class QSnmpTransport {
public:
    using CorrelationIdPeek = std::function<std::optional<qint32>(QByteArrayView)>;

    // Per-request authenticity gate, in the CorrelationIdPeek spirit: runs
    // over the raw bytes of a correlated, source-verified datagram BEFORE
    // it completes the pending request. Returning false drops the datagram
    // (counted as droppedFiltered) and leaves the request armed with its
    // remaining timeout/attempt budget — the genuine response can still
    // arrive. v1/v2c sessions verify the community string here (the
    // community is the authenticator: an off-path attacker who can guess
    // the request-id but not the community must not be able to abort live
    // requests, RFC 1157 §4.1 step 3 discard rule); a v3 transport would check
    // the security parameters instead. Must never throw.
    using ResponseFilter = std::function<bool(const QByteArray &)>;

    explicit QSnmpTransport(CorrelationIdPeek peek)
        : m_peek(std::move(peek)),
          m_lastId(QRandomGenerator::global()->bounded(1, std::numeric_limits<qint32>::max())) {
        m_listener.setDatagramHandler([this](const QNetworkDatagram & d) { dispatch(d); });
    }

    QSnmpTransport(const QSnmpTransport &) = delete;
    QSnmpTransport & operator=(const QSnmpTransport &) = delete;

    // Binds the underlying socket. The default AnyIPv4 suits IPv4 targets;
    // pass QHostAddress::Any / AnyIPv6 for IPv6 peers.
    std::expected<void, QString> open(const QHostAddress & bindAddress = QHostAddress::AnyIPv4, quint16 port = 0) {
        if (m_listener.isBound())
            return std::unexpected(QStringLiteral("transport is already open"));
        return m_listener.bind(bindAddress, port);
    }

    bool isOpen() const {
        return m_listener.isBound();
    }

    quint16 localPort() const {
        return m_listener.localPort();
    }

    void close() {
        m_listener.close();
    }

    // Allocates a correlation id (the request-id for v1/v2c sessions, the
    // msgID for v3): starts at a random positive value and increments,
    // skipping ids still in flight; always in [1, INT32_MAX].
    qint32 allocateRequestId() {
        do {
            m_lastId = (m_lastId >= std::numeric_limits<qint32>::max()) ? 1 : m_lastId + 1;
        } while (m_pending.contains(m_lastId));
        return m_lastId;
    }

    // Sends `payload` to `to` and resolves with the raw response bytes for
    // `requestId`, retransmitting per `policy`. Any number of requests may
    // be in flight concurrently; responses are demultiplexed by request-id
    // and verified against the request's destination endpoint (responses
    // from unexpected sources are dropped and the request keeps waiting).
    //
    // The returned task completes with:
    //  - the response payload, or
    //  - Timeout after 1 + retries unanswered attempts,
    //  - Cancelled when `st` is stopped (the pending entry is removed
    //    promptly; a response that already arrived still wins),
    //  - NetworkError / MessageTooLarge / NotOpen / DuplicateRequestId.
    //
    // `requestId` must match the id the peek will extract from the
    // response — the session layer obtains it from allocateRequestId(),
    // encodes it into `payload`, then calls this. Retransmissions resend
    // the identical payload, so all attempts share one id and a late
    // response to an earlier attempt satisfies the request (the pending
    // entry lives across attempts). RFC 3416 §4.1 permits either id-reuse
    // or a fresh id per retransmission; qsnmp reuses, trading per-attempt
    // RTT measurement for late-response tolerance [compliance CC-3].
    //
    // `filter` (optional) gates correlated datagrams on authenticity — see
    // ResponseFilter. Rejected datagrams do not consume the request.
    QtCoroutine::QTask<std::expected<QByteArray, QSnmpTransportError>>
    sendRequest(QByteArray payload, Endpoint to, qint32 requestId, QSnmpRetryPolicy policy = {},
                std::stop_token st = {}, ResponseFilter filter = {}) {
        if (!m_listener.isBound())
            co_return std::unexpected(
                QSnmpTransportError{TransportErrorKind::NotOpen, QStringLiteral("transport is not open"), 0});
        if (payload.size() > maxDatagramSize)
            co_return std::unexpected(
                QSnmpTransportError{TransportErrorKind::MessageTooLarge,
                                    QStringLiteral("payload of %1 bytes exceeds the %2-byte UDP limit")
                                        .arg(payload.size())
                                        .arg(maxDatagramSize),
                                    0});
        if (m_pending.contains(requestId))
            co_return std::unexpected(
                QSnmpTransportError{TransportErrorKind::DuplicateRequestId,
                                    QStringLiteral("request-id %1 is already in flight").arg(requestId), 0});

        Pending entry(to);
        entry.filter = std::move(filter);
        m_pending.insert(requestId, &entry);
        // Runs at co_return and also if the caller destroys the task while
        // it is suspended (frame destruction unwinds locals).
        const auto deregister = qScopeGuard([this, requestId] { m_pending.remove(requestId); });

        const int totalAttempts = std::max(0, policy.retries) + 1;
        for (int attempt = 0; attempt < totalAttempts; ++attempt) {
            if (m_listener.send(payload, to) < 0) {
                ++m_stats.sendFailures;
                co_return std::unexpected(QSnmpTransportError{
                    TransportErrorKind::NetworkError,
                    QStringLiteral("send to %1 failed: %2").arg(to.toString(), m_listener.errorString()), attempt + 1});
            }
            ++m_stats.sent;
            if (attempt > 0)
                ++m_stats.retransmissions;

            if (!entry.response) {
                // dispatch() rings the doorbell after storing the response.
                // The single-thread design means dispatch() can only run
                // while we are suspended here — but its doorbell event may
                // lose the event-queue race against the timeout/cancel
                // wake-ups, so `entry.response` is re-checked on every path.
                auto woke = co_await QtCoroutine::signal(&entry.doorbell, &QTimer::timeout)
                                .cancelledBy(st)
                                .withTimeout(policy.timeout)
                                .asExpected();
                if (!woke && !entry.response) {
                    if (woke.error().wasTimedOut())
                        continue; // next attempt
                    co_return std::unexpected(
                        QSnmpTransportError{TransportErrorKind::Cancelled,
                                            QString::fromUtf8(woke.error().message().data(),
                                                              static_cast<qsizetype>(woke.error().message().size())),
                                            attempt + 1});
                }
            }
            if (entry.response)
                co_return std::move(*entry.response);
        }
        co_return std::unexpected(QSnmpTransportError{
            TransportErrorKind::Timeout,
            QStringLiteral("no response from %1 after %2 attempt(s)").arg(to.toString()).arg(totalAttempts),
            totalAttempts});
    }

    qsizetype pendingCount() const {
        return m_pending.size();
    }

    const QSnmpTransportStats & stats() const {
        return m_stats;
    }

    void resetStats() {
        m_stats = {};
    }

    // The underlying pump (socket tuning via listener().socket()). Do not
    // change its datagram handler — the transport owns it.
    QSnmpDatagramListener & listener() {
        return m_listener;
    }

private:
    struct Pending {
        explicit Pending(const Endpoint & source)
            : expectedSource(source) {
            doorbell.setSingleShot(true);
        }
        Endpoint expectedSource;
        ResponseFilter filter;
        std::optional<QByteArray> response;
        // Rung (started with 0ms) by dispatch() once `response` is stored.
        // QTimer::timeout is an existing Qt signal, so this stays moc-free
        // in a header-only library.
        QTimer doorbell;
    };

    void dispatch(const QNetworkDatagram & datagram) {
        QByteArray data = datagram.data();
        const std::optional<qint32> id = m_peek ? m_peek(QByteArrayView{data}) : std::nullopt;
        if (!id) {
            ++m_stats.droppedUnmatched;
            return;
        }
        const auto it = m_pending.constFind(*id);
        if (it == m_pending.cend()) {
            // Unknown id: stray, spoofed, or a late duplicate of a request
            // that already completed (its entry has been removed).
            ++m_stats.droppedUnmatched;
            return;
        }
        Pending * entry = it.value();
        // Tolerant comparison: a dual-stack socket reports IPv4 peers as
        // IPv4-mapped IPv6 addresses.
        if (datagram.senderPort() != entry->expectedSource.port ||
            !datagram.senderAddress().isEqual(entry->expectedSource.address)) {
            ++m_stats.droppedWrongSource;
            return;
        }
        // Authenticity gate: a rejected datagram must NOT consume the
        // request — the entry stays armed with its remaining timeout and
        // attempt budget so the genuine response can still arrive.
        if (entry->filter && !entry->filter(data)) {
            ++m_stats.droppedFiltered;
            return;
        }
        entry->response = std::move(data);
        m_pending.remove(*id); // late duplicates now drop as unmatched
        ++m_stats.matched;
        entry->doorbell.start(0);
    }

    QSnmpDatagramListener m_listener;
    CorrelationIdPeek m_peek;
    QHash<qint32, Pending *> m_pending;
    QSnmpTransportStats m_stats;
    qint32 m_lastId = 0;
};

} // namespace qsnmp
