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
- **Community mismatches are discarded, not surfaced** (RFC 1157 §4.1
  step 3).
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

### getAll(oids, options)

Chunked multi-OID get for lists of any size. The input splits into
contiguous chunks of at most `options.maxPerRequest` (default 20, the
same MTU reasoning as walk's `maxRepetitions` [TM-5]); every chunk is a
normal GET, all chunks issued concurrently over the one session (the
transport's request-id correlation keeps them apart). GET responses echo
their request's varbind order (RFC 3416 §4.2.1), so concatenating chunk
results in chunk order restores the input order exactly — regardless of
completion order.

Size recovery: a `tooBig` agent error — or, on v3, the local
`MessageTooLarge` for a request over the negotiated msgMaxSize — halves
the chunk and retries, recursively, down to single-varbind requests
whose `tooBig` is surfaced as the call's error. Recovery is sequential
*within* a chunk: no request floods against an agent that just declared
itself overloaded.

Failure semantics: per-varbind v2c exceptions pass through, as for
`get()`. Any hard error fails the whole call — the failing chunk
requests stop on a stop source shared by all chunks (chained to the
caller's token), the siblings settle as cancelled, and the root-cause
error, not the induced cancellations, is returned.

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

### walkTable(entryOid, options)

Conceptual-table retrieval on top of `walk` — the RFC 2578 §7.7 grouping
step, which is pure SNMP semantics: a cell's name is
`entryOid.column.index`, so each varbind splits at the entry length into
its column arc and index suffix. Cells collect into
`QSnmpTableRow{index, indexDotted, columns}` keyed by column arc; rows
return sorted by index `Oid` (lexicographic arc order — MIB index
order). Sparse tables leave holes in `columns`; varbinds in the subtree
with no index arcs after the column are not cells and are skipped.

`options.columns` restricts retrieval to the declared column subtrees
(`entryOid.c` each, deduplicated) — one walk per column, run
concurrently like getAll's chunks (shared stop source chained to the
caller's token, root-cause error preference). Cheaper than walking a
wide table when the caller wants few of its columns. `options.walk`
applies to each underlying walk.

### sendInform(trapOid, varbinds)

v2c only (rejected on v1 sessions before any send). Prepends
`sysUpTime.0` (session-relative TimeTicks) and `snmpTrapOID.0` per
RFC 3416 §4.2.6, then runs the normal verb core — the transport's
retransmission machinery doubles as the inform delivery guarantee, and
the Response echo from the receiver is the acknowledgment (§4.2.7).

## SNMPv3 flow (task #12, on the task #6 USM primitives)

Setting `QSnmpSessionConfig::v3User` switches the session to SNMPv3 — the
same verbs (and walk, and sendInform) run unchanged over the v3 envelope.
The transport is constructed with `peekMsgId` instead of `peekRequestId`:
msgID is the v3 correlation key (always plaintext, while the inner
request-id may be encrypted) — this is what the `CorrelationIdPeek`
generalization existed for.

Per-session non-authoritative state (`V3EngineState`): discovered
engineID, boots/time with a local extrapolation timer, localized keys
(derived once per engineID), the privacy salt counter (random start,
consumed-and-incremented by `usm::encryptInMessage` — never reused under a
key), and the peer's negotiated msgMaxSize (`min(ours, theirs)`; oversize
requests fail typed before sending).

Request flow (RFC 3414 §3.2, non-authoritative):

1. **Discovery** (§4): noAuthNoPriv probe with empty engineID → the
   engine's unauthenticated `usmStatsUnknownEngineIDs` Report carries its
   snmpEngineID. Keys localize now. The Report's boots/time are
   **deliberately not adopted** — it is unauthenticated, and a spoofed
   clock would poison the timeline (§3.2.7b updates only from authentic
   messages).
2. **Time sync** (§2.3, auth levels only): signed request with
   boots/time = 0 → the engine's **signed** `usmStatsNotInTimeWindows`
   Report (verified by the response filter) carries the real clock.
3. **The request**: sign per securityLevel (`usm::encodeSigned`), encrypt
   first for authPriv (`usm::encryptInMessage`). The transport
   `ResponseFilter` is the v3 authenticity gate: it accepts datagrams that
   verify with the session key, plus the unauthenticated identity-level
   Reports an engine *cannot* sign (UnknownEngineIDs, UnknownUserNames,
   UnsupportedSecLevels); forged noAuthNoPriv "Responses" are dropped
   without consuming the request — same defense as the community filter.
4. **Report handling**: `usmStatsNotInTimeWindows` → adopt the (verified)
   clock and retry once; `usmStatsUnknownEngineIDs` → rediscover once
   (engine identity changed, e.g. replaced hardware); anything else (or a
   second occurrence) → typed `Kind::Security` error carrying the
   `usm::UsmStat`. Verified responses keep the timeline fresh (§3.2.7b).

Credential validation (`QSnmpV3User::validate`) fails fast — including
authPriv requested on a build without `QSNMP_WITH_PRIVACY` — before any
datagram is sent.

### Authoritative engine identity (`qsnmp/engineidentity.hpp`)

`QSnmpEngineIdentity` packages the agent-side state v3 serving will need:
RFC 3411 §5 engineID generation (enterprise | 0x80, format 5, CSPRNG
octets), the persisted snmpEngineBoots counter (incremented per start;
**refuses to start if persistence fails** — an unsaved boots counter
breaks replay protection), monotonic engineTime with the §2.2 rollover
(boots++ at 2³¹−1 s), and the ±150 s `inTimeWindow` check. Pluggable
load/save callbacks with a file-backed convenience factory. The agent
engine adopts this when it grows v3 serving.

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
getAll (chunk split + in-order merge, out-of-order completion via a
dropped-then-retransmitted chunk, tooBig halving with exact request
count, single-OID tooBig surfacing, root-cause error over induced
cancellations, exception passthrough, empty input),
community and PDU-type mismatches, v2c bulk walk across batches with
subtree exit, v1 walk with noSuchName termination, non-increasing-OID
guard, maxResults cap, walkTable (row/column grouping, multi-arc +
sparse indexes with non-cell skipping, declared-column restriction with
dedupe and probe confinement, v1, per-column failure root cause, empty
table), inform standard-varbind injection + ack await +
retransmit-to-timeout + v1 rejection, trap listener for v1
(generic + enterprise-specific mapping) and v2c traps, end-to-end inform
ack (session ↔ listener), malformed/foreign skipping, and prompt
mid-walk cancellation.
