# Manager session layer design (`qsnmp/session.hpp`)

The ergonomic manager API on top of the codec (`qsnmp/message.hpp`) and the
transport (`qsnmp/transport.hpp`). Three pieces: `QSnmpError` (typed error
mapping), `QSnmpSession` (verbs + walk + inform sender), and
`QSnmpTrapListener` (notification receiver with automatic inform acks).

Every operation returns `QTask<std::expected<T, QSnmpError>>` — failures
are values, `co_await`-able from coroutines, and reachable from plain code
via QTask's `.then()`/`.toFuture()`.

## Error model

| Kind         | Meaning                                            | Details carried |
|--------------|----------------------------------------------------|-----------------|
| `Transport`  | timeout, cancellation, socket failure              | `QSnmpTransportError` (incl. attempts) |
| `Decode`     | request would not encode / response would not decode | `qsnmp::Error` (BER or semantic) |
| `AgentError` | Response with `error-status != noError`            | `ErrorStatus`, 1-based `errorIndex` [CC-4], `errorOid()` resolved against the request |
| `Mismatch`   | decoded fine, but not a valid response (wrong PDU type, version, community, request-id echo) | text |

Deliberate choices:
- **v2c exceptions are not errors.** `noSuchObject` / `noSuchInstance` /
  `endOfMibView` stay in the returned varbinds (`Value::isException()`).
- **v1 legacy statuses pass through** unchanged on v2c sessions
  (noSuchName/badValue/readOnly — proxy compatibility) [CC-6].
- **Error responses return no varbinds** — RFC 3416 §4.2.4 says receivers
  ignore the values [CC-7]; the error carries index + OID instead.
- **Community mismatches are discarded, not surfaced** (RFC 1157 §4.1.1).
  The session installs a transport `ResponseFilter` that shallow-compares
  the response community (`peekCommunity`) before a correlated datagram
  may complete the request: a mismatch is dropped (counted as
  `transport().stats().droppedFiltered`) and the pending request stays
  armed with its remaining timeout/attempt budget, so the genuine response
  still lands. Security rationale: the community is the authenticator —
  failing fast on a bad community would let an off-path attacker who can
  spoof the source endpoint and guess the request-id (but who does NOT
  know the community) abort live requests. The post-decode community
  check in `checkResponse` remains as a defense-in-depth backstop only.

## QSnmpSession

Configured with `{target endpoint (port 0 → 161), version, community,
retry policy, bind address}`. Owns its `QSnmpTransport` (constructed with
the codec's `peekRequestId`); opens lazily on first use or eagerly via
`open()`. One session per thread; the session outlives its tasks.

Version gating [CX-1]: `getBulk` on a v1 session is rejected up front with
`Kind::Mismatch` — no silent downgrade to getNext (the result shapes
differ). `walk()` is the API that adapts its iteration verb to the
session version. `sendInform` is gated the same way.

The verb core (one code path for get/getNext/getBulk/set/inform):

```
allocate correlation id → build Pdu → Message::encode() (validates: qsnmp
never emits non-compliant bytes [TM-1]) → transport.sendRequest (timeout ×
retransmit, stop_token) → Message::decode() — exactly once → checks:
Response PDU type, request-id echo [CC-1], version echo, community match →
error-status mapping → varbinds
```

### walk(root, options)

- v1: `getNext` iteration; an `AgentError{noSuchName}` **terminates the
  walk cleanly** (v1 has no `endOfMibView`, RFC 1157 §4.1.3).
- v2c: `getBulk(nonRepeaters=0, maxRepetitions=20)` by default;
  `options.useGetBulk=false` falls back to getNext for agents with broken
  GetBulk. The default 20 keeps responses well under typical MTUs [TM-5].
- Termination: `endOfMibView` value, or first OID outside the subtree.
- Loop guard: a non-increasing OID (`next <= cursor`, lexicographic via
  `Oid::operator<=>`) aborts with `Mismatch` — a looping agent would
  otherwise walk forever (RFC 3416 §4.2.2.1).
- `options.maxResults` bounds collection (0 = whole subtree).
- Prefix roots shorter than two arcs (`walk(Oid{1})` = walk everything
  under iso) are normalized to an encodable initial cursor by appending
  0-arcs ("1" → "1.0") — X.690 packs the first two arcs into one octet, so
  a 1-arc OID cannot appear as a varbind name; the normalized request is
  byte-identical to what net-snmp sends for the same walk. Subtree
  membership still checks against the original root.

### sendInform(trapOid, varbinds)

v2c only (rejected on v1 sessions before any send). Prepends
`sysUpTime.0` (session-relative TimeTicks) and `snmpTrapOID.0` per
RFC 3416 §4.2.6, then runs the normal verb core — the transport's
retransmission machinery doubles as the inform delivery guarantee, and
the Response echo from the receiver is the acknowledgment (§4.2.7).

## QSnmpTrapListener

Binds (default `162`) a `QSnmpDatagramListener` in pull mode;
`co_await next(stop_token)` yields normalized `QSnmpNotification`s:

- **v1 Trap-PDU**: original fields preserved in `.v1`; `trapOid`
  synthesized per RFC 3584 §3.1 (generic 0..5 →
  `1.3.6.1.6.3.1.1.5.(g+1)`; enterpriseSpecific →
  `enterprise.0.specificTrap`); `sysUpTime` from the trap timestamp.
- **SNMPv2-Trap / InformRequest**: `trapOid`/`sysUpTime` extracted from
  the standard leading varbinds (tolerant scan, not positional);
  `varbinds` is the list as received.
- **Informs are acknowledged automatically before being surfaced**
  (§4.2.7): Response with the same request-id and varbinds, `noError`,
  sent from the bound socket so the ack originates from port 162 [TM-6].
  If the echo would exceed 65507 bytes, a `tooBig` Response with an empty
  varbind list is sent instead (§4.2.7 fallback).
- Malformed datagrams (`malformedCount()`) and well-formed non-notification
  PDUs (`ignoredCount()`) are counted and skipped, never surfaced;
  `informsAcked()` counts acks. Flood protection via
  `listener().setBufferLimit()`.

## Test coverage (`tests/test_session.cpp`)

Scripted loopback `FakeAgent` (built on the listener primitive, push
mode). Covers: peekRequestId round-trips (positive/negative/boundary ids,
v1-trap and garbage rejection, full truncation sweep), all four verbs
(+v1), GetBulk field encoding, AgentError mapping with errorOid
resolution, per-varbind exceptions, timeout/retransmission counting,
community and PDU-type mismatches, v2c bulk walk across batches with
subtree exit, v1 walk with noSuchName termination, non-increasing-OID
guard, maxResults cap, inform standard-varbind injection + ack await +
retransmit-to-timeout + v1 rejection, trap listener for v1
(generic + enterprise-specific mapping) and v2c traps, end-to-end inform
ack (session ↔ listener), malformed/foreign skipping, and prompt
mid-walk cancellation.
