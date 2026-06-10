# Transport layer design (`qsnmp/transport.hpp`)

Async UDP substrate for both sides of qsnmp. Codec-agnostic: it moves raw
`QByteArray` datagrams; SNMP encoding/decoding happens above it.

```
QSnmpDatagramListener            — shared pump: bind/send + push or pull consumption
   ├── QSnmpTransport (manager)  — correlation-id demux, sendRequest coroutine,
   │                               timeout × retransmission, stop_token cancellation
   ├── agent engine (port 161)   — pull loop: co_await listener.next(st)
   └── trap receiver (port 162)  — pull loop + inform acks via listener.send()
```

## Thread affinity and lifetime

Single-thread-affine throughout, mirroring the QTask contract (owner-side
QTask operations must stay on the owning thread): create and use a
listener/transport — and every coroutine it returns — on one thread with a
running event loop. No internal locking; one transport per thread.
`request_stop()` on a `std::stop_source` may come from any thread
(QtCoroutine marshals the resume back).

A listener/transport must outlive every coroutine it returned. Shutdown
order: `request_stop()`, let tasks settle, then destroy. Destroying a
pending `QTask` directly is also safe — frame destruction unwinds the
coroutine's locals, which deregisters the pending request (tested).

## QSnmpDatagramListener

- Owns a `QUdpSocket`; on every `readyRead` it drains **all** pending
  datagrams (Qt only re-emits `readyRead` after a full drain — reading one
  datagram per signal deadlocks under bursts).
- Two consumption modes, one at a time:
  - **push** — `setDatagramHandler(fn)`, invoked synchronously per
    datagram. Used by `QSnmpTransport`'s dispatcher.
  - **pull** — `co_await next(stop_token)` →
    `std::expected<QNetworkDatagram, AwaitCancelled>`. Datagrams arriving
    while the consumer is busy are buffered in an internal FIFO, so none
    are lost. Intended use is a single pull-consumer per listener; each
    datagram is delivered to exactly one `next()`.
- `send(payload, endpoint)` transmits **from the bound socket**, so replies
  originate from the service port — the RFC 1157 §4.1 step 4 same-source
  rule for agent responses (161) and inform acks (162) [compliance TM-6].
- Flood protection: `setBufferLimit(n)` caps the pull FIFO (default 0 =
  unbounded). Overflow drops the **oldest** datagram (a stale request has
  usually been retransmitted or abandoned by its manager already) and
  increments `droppedDatagrams()` — the moral equivalent of
  `snmpSilentDrops`. Agents on port 161 should set a limit.
- Sizes: accepts any UDP datagram (up to 65507 = `qsnmp::maxDatagramSize`),
  comfortably above the RFC 3417 §3.2 484-octet floor
  (`qsnmp::minimumMessageSize`) [compliance TM-3]. Oversized sends are
  rejected (`-1`) without touching the socket.
- Dual stack: bound to `Any`/`AnyIPv6`, IPv4 peers appear as IPv4-mapped
  IPv6 sender addresses. The listener does not normalize; compare with
  `QHostAddress::isEqual()` (tolerant) or bind `AnyIPv4`.
- Escape hatch: `socket()` for receive-buffer sizing, multicast membership,
  TTL.

## QSnmpTransport (manager-side correlation)

Constructed with a `CorrelationIdPeek`: a cheap shallow parse extracting
the correlation id from raw response bytes. The transport assumes nothing
about the id's meaning — v1/v2c sessions peek the PDU request-id; an
SNMPv3 transport peeks `msgID` from the message header instead. The peek
returns `nullopt` (never throws) for garbage, truncated input, or v1
Trap-PDUs. Full decoding happens exactly once, in the session layer,
after the match.

`sendRequest(payload, to, requestId, policy, stop_token)`:

```
register pending entry (keyed by correlation id)        — RAII deregistration
for attempt in 0 ..= retries:                            (default 1s × 3)
    listener.send(payload)        — identical bytes every attempt: all
                                    attempts share one id, so a late reply
                                    to attempt 1 satisfies attempt 3
                                    [compliance CC-3: id-reuse documented]
    await doorbell | timeout | cancellation
    response delivered  -> return bytes
    stop requested      -> return Cancelled (entry removed promptly)
    timeout             -> next attempt
return Timeout (attempts = retries + 1)
```

Dispatch (push handler on the internal listener): peek id → look up the
pending entry [compliance CC-2: many in flight] → verify the source
endpoint equals the request's destination (tolerant IPv4-mapped compare;
mismatches counted as `droppedWrongSource` — anti-spoof/stale) → apply
the request's optional `ResponseFilter` (authenticity gate: a rejected
datagram is counted as `droppedFiltered` and dropped WITHOUT consuming
the request — the entry stays armed with its remaining timeout/attempt
budget; v1/v2c sessions verify the community here per the RFC 1157
§4.1.1 discard rule, a v3 transport would check security parameters) →
store the response, remove the entry, ring the entry's doorbell. Unknown
ids, late duplicates (entry already removed) and unparseable datagrams
are counted as `droppedUnmatched`. Stats: `sent / retransmissions /
sendFailures / matched / droppedUnmatched / droppedWrongSource /
droppedFiltered`, plus `pendingCount()`.

Errors are values: `std::expected<QByteArray, QSnmpTransportError>` with
kind ∈ {Timeout, Cancelled, NetworkError, MessageTooLarge, NotOpen,
DuplicateRequestId} and the attempt count.

`allocateRequestId()` yields ids in `[1, INT32_MAX]`, random start,
incrementing, skipping ids still in flight.

### Implementation note: the QTimer doorbell

qsnmp is a header-only INTERFACE target — no moc, therefore no custom
signals. Each pending request owns a single-shot `QTimer` ("doorbell");
the requester awaits `QTimer::timeout` via
`QtCoroutine::signal(...).cancelledBy(st).withTimeout(policy.timeout)`,
and `dispatch()` rings it with `start(0)` after storing the response.
Everything is same-thread, so the only subtlety is event-queue ordering:
the doorbell's 0 ms fire can lose the race against the timeout/cancel
wake-up, which is why `entry.response` is re-checked on every wake path.

The same constraint shapes the listener: pull mode awaits the socket's own
`readyRead`, relying on the drain slot (connected first, in the
constructor) having filled the FIFO before the awaiter resumes.

## Test coverage (`tests/test_transport.cpp`)

Loopback `FakeResponder` scripted per scenario: out-of-order correlation of
concurrent requests, timeout after all attempts (counts + elapsed),
retransmission success on 2nd attempt, duplicate response dropped, wrong
request-id ignored, wrong source endpoint dropped, garbage ignored, prompt
stop_token cancellation, pending-entry cleanup on task destruction,
oversized/not-open/duplicate-id argument errors, unique positive id
allocation, FIFO burst buffering and ordering, buffer-limit drop-oldest +
counter, push/pull mode behavior, bound-port reply source, oversized send
rejection.
