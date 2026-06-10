# qsnmp Agent engine — design (task #5)

Scope: `include/qsnmp/agent.hpp` — `QSnmpMibRegistry`, `QSnmpAgent`, agent-side
notifications. Tests: `tests/test_agent.cpp`. Compliance anchor:
`docs/compliance.md` (RAT-1, RAT-2, RAT-3, DEV-1 are implemented here).

## Core idea

`qsnmp::Oid::operator<=>` is arc-lexicographic — exactly the MIB traversal
order RFC 3416 §4.2.2.1 requires. The MIB instance registry is therefore a
plain `std::map<Oid, Entry>`:

- exact get (Get, §4.2.1 rule 1) = `map.find()`
- lexicographic successor (GetNext/GetBulk, §4.2.2 rule 1) = `map.upper_bound()`
  — strict successor, so the requested name itself is correctly excluded
- v1 Counter64 invisibility (RFC 3584 §4.2.2.1) = advance the cursor past
  entries whose value reads back as Counter64

## MIB registry

`QSnmpMibRegistry` maps **instance** OIDs (`sysDescr.0`, table cells) to value
sources. Three source kinds, one `std::variant`:

| kind | registration | read path |
|---|---|---|
| static `Value` | `insert(oid, value)` / `insertWritable(oid, value)` | copied out |
| `SyncReader` (`std::function<Value()>`) | `insert(oid, reader)` | called inline |
| `AsyncReader` (`std::function<QTask<Value>()>`) | `insert(oid, reader)` | awaited, bounded by `readerTimeout` |

Writable entries: `insertWritable` (static, type-checked replacement) or a
`WriteHandler{expectedType, test, commit, undo}` attached to a reader — the
two-phase Set hooks (§4.2.5). A throwing/timed-out reader produces genErr at
that binding's index.

**Reentrancy invariant**: the engine never holds map iterators across a
coroutine suspension. `Entry` is a self-contained snapshot (copied out of the
map before any await); GetNext/GetBulk walks re-seek by OID cursor on every
step. Consequence: an `AsyncReader` may mutate the registry while the engine
is suspended on it — the walk continues correctly over the mutated map
(regression test: `registryMutationDuringSuspendedBulkWalk`).

RAT-1 (`hasPrefixRelation`): a missed Get name yields **noSuchInstance** when
it is a strict prefix of a registered instance (`sysDescr` without `.0`) or a
registered instance is a strict prefix of it (`sysDescr.0.5`); **noSuchObject**
otherwise. Ancestor probe is O(arcs × log n), successor probe is one
`lower_bound`.

## Engine structure

Two sockets, both single-thread-affine with the agent:

1. **`QSnmpDatagramListener` on `config.port`** (161 default, 0 in tests) —
   the serve loop, pull mode. `config.queueDepth` maps onto the listener's
   bounded FIFO (drop-oldest + `droppedDatagrams()`), so floods cannot grow
   memory while a coroutine reader has the loop suspended.
2. **`QSnmpTransport` on an ephemeral port** (lazily created) — all outgoing
   notifications. Informs reuse the transport's request-id correlation,
   retransmission policy and source verification wholesale; inform
   acknowledgments therefore never mix with incoming requests and the serve
   loop needs no PDU demultiplexing.

Serve loop (a `QTask<void>`, stop via `std::stop_source`):

```
for (;;) {
    datagram = co_await listener.next(stopToken)   // cancelled -> exit
    try { co_await handleDatagram(datagram) } catch (...) { ++silentDrops }
}
```

Requests are served strictly one at a time in arrival order; bursts buffer in
the listener FIFO. `handleDatagram` validation ladder (all drops are silent,
per RFC discard semantics, and counted in `stats().silentDrops`):

1. `Message::decode` failure → drop (snmpInASNParseErrs cases).
2. Non-request PDU (Response/Inform/TrapV1/TrapV2/Report) → drop.
3. GetBulk inside a v1 message → drop (not an RFC 1157 PDU).
4. v1 request carrying a Counter64 *value* → drop (RFC 3584 §4.2.2.1; RB-7).
5. Unknown community → drop + `authenticationFailure` handler (the hook for
   user-emitted authenticationFailure traps, suppressible per RFC 1157
   §4.1.6.5) + stat.
6. Read-only community + Set → handled in processing as noAccess@1 (§4.2.5
   rule 1), noSuchName in v1.
7. X.660-invalid varbind names (e.g. 1-arc `"1"`): legal as GetNext/GetBulk
   cursors (real managers start walks there); dropped for Get/Set because the
   mandatory response echo cannot be BER-encoded.

## PDU semantics

All processors produce **v2c semantics**; a v1 requester gets the RFC 3584
translation pass afterwards (`translateToV1`). The single exception is the
GetNext walk itself, which must skip Counter64 *during* traversal for v1
(post-hoc translation cannot un-skip).

- **Get** (§4.2.1): per-varbind value / noSuchInstance / noSuchObject (RAT-1);
  reader failure → genErr@i with the request list echoed.
- **GetNext** (§4.2.2): strict successor per binding; exhausted →
  `endOfMibView` named after the request OID.
- **GetBulk** (§4.2.3, v2c only): N = min(max(non-repeaters,0), |bindings|),
  M = max(max-repetitions,0), R = |bindings|−N. N single successors, then M
  rounds over R cursors. Early stop when a whole round is endOfMibView
  (reason 2) and when a generous size estimate exceeds the limit (reasons
  1/3 — also the defence against `M = 2^31` request DoS). Response is trimmed
  to `maxMessageSize` by binary-searching the largest leading binding run
  that fits — possibly zero bindings, always noError, **never tooBig**
  (RAT-2). genErr indexes the original request binding.
- **Set** (§4.2.5): the size pre-check runs first (echo response with maximal
  error fields vs. `maxMessageSize` → tooBig before any validation). Phase 1
  validates every binding in order — noAccess (write view), notWritable
  (missing, or present without write support), wrongType (`expectedType` /
  static type mismatch; exception markers are never assignable), then the
  user `test()` verdict (wrongValue, wrongLength, inconsistentValue,
  resourceUnavailable, ... pass through; throw/noError → genErr). Phase 2
  commits all-or-nothing: a failed commit rolls back prior commits in reverse
  (static values restore their snapshot, handlers run `undo()`) →
  commitFailed@i; an impossible rollback → undoFailed with error-index 0.
- **Response always echoes the request-id**, including every error and tooBig
  alternate.

tooBig (Get/GetNext/Set only): alternate response with **empty** bindings,
error-index 0, in both versions (v2c per §4.2.1; v1 per DEV-1 — the RFC 1157
"identical form" echo is self-defeating). If even the alternate cannot be
sent, the message is discarded (the snmpSilentDrops case).

v1 translation (RFC 3584 §4.2.2.2/§4.2.2.3/§4.4 + RAT-3): a noError response
containing an exception or Counter64 value becomes noSuchName at the first
such index with the request list echoed; error statuses map per the §4.4
table (wrongType/wrongLength/wrongEncoding/wrongValue/inconsistentValue →
badValue; noAccess/notWritable/noCreation/inconsistentName/authorizationError
→ noSuchName; resourceUnavailable/commitFailed/undoFailed → genErr).
readOnly(4) is never generated.

## Notifications

`objects` never include sysUpTime.0/snmpTrapOID.0 — the engine prepends them
for v2c (§4.2.6/§4.2.7) from its own uptime clock (`QElapsedTimer`, 10ms
TimeTicks, wraps at ~497 days).

- `sendTrap(target, trapOid, objects)` — v2c target: SNMPv2-Trap. v1 target:
  RFC 3584 §3.2 translation — the six standard `snmpTraps.k` OIDs map to
  generic-trap k−1/specific 0 with enterprise from a caller-supplied
  `snmpTrapEnterprise.0` object (else `snmpTraps`); anything else is
  enterpriseSpecific(6), enterprise = trapOid minus two arcs if the
  next-to-last is 0 else minus one, specific = last arc. agent-addr =
  `config.agentAddress`, else the listener's concrete IPv4 bound address,
  else 0.0.0.0. Counter64 objects → InvalidArgument (§3.2 rule 6).
- `sendTrapV1(target, enterprise, generic, specific, objects)` — direct
  RFC 1157 form, no prepended bindings.
- `sendInform(target, trapOid, objects, policy, stopToken)` → `QTask` —
  v2c only (RFC 3584 §4.3.2). One `QSnmpTransport::sendRequest` call does
  retransmission and correlation; the same request-id is reused across
  retransmissions (RFC 3416 §4.1 sanctions this). Result distinguishes
  Transport (timeout/cancel, with attempt count), RemoteError (Response with
  non-zero error-status), MalformedResponse, EncodeFailed, InvalidArgument.

## System group

`enableSystemGroup(QSnmpSystemGroup)` registers sysDescr.0, sysObjectID.0,
sysUpTime.0 (SyncReader off the agent clock), and writable sysContact.0 /
sysName.0 / sysLocation.0 (read-write in RFC 3418).

## Lifecycle

`start()` binds (port 0 supported; `localPort()`), applies `queueDepth`,
launches the serve loop. `stop()` requests cancellation; the loop settles
through the event loop (`isRunning()` flips) and `start()` can rebind-free
restart. Destruction order is deliberate: the serve task is the last member,
so its suspended frames unwind while the listener/registry still exist.

## Deliberate non-goals (this task)

- No MIB-definition awareness (object types, ranges, table schemas): the
  registry is instance-level; `WriteHandler.test` is where value constraints
  live. noCreation/inconsistentName are available to handlers but the engine
  itself has no creation model — missing instances are notWritable.
- No pipelined request processing: strictly serial, by design (registry
  consistency without locks; the FIFO absorbs bursts).
- v3 (task #6/#12) sits above: this engine is community-based; the v3 message
  layer reuses the same PDU processing.

## SNMPv3 serving (task #18, added after the original drop)

Configured `v3Users` turn the agent into the RFC 3414 authoritative engine.
Composition, not reimplementation: codec's pure USM primitives
(verify/decryptInMessage inbound, encryptInMessage/encodeSigned outbound),
the shipped `QSnmpEngineIdentity` (RFC 3411 §5 generation, persisted boots
with refuse-to-start-on-save-failure, §2.2 time rollover, ±150 s window) and
the SAME PDU processors as v2c (RFC 3416 over v3; the v1 translation layer
simply does not apply).

Routing: `peekMsgId` answers only for version-3 envelopes, so v3 datagrams
fork off before the community decode; with no configured users they fall
through and drop exactly as before.

The §3.2 receive ladder, each step counted in `stats().usmStats`:
unknown/empty engineID → unauthenticated identity Report (engine ID only —
boots/time ZERO, the ratified never-seed-timeliness-unauthenticated rule);
unknown user → unknownUserNames Report; securityLevel above the user's
capability OR below its required minimum (the VACM-less anti-downgrade rule:
configured keys imply the minimum, relaxable per user) → unsupportedSecLevels;
MAC failure → wrongDigests Report, never any response; out-of-window →
SIGNED notInTimeWindows Report carrying our clock (the only unauthenticated→
trusted transition); decrypt failure → SIGNED decryptionErrors Report. Only
the default context (empty/our engineID, empty name) is served.

Responses echo msgId and securityLevel, carry our boots/time, and are sealed
per the request level (encrypt-then-sign). Size control honors
min(requester msgMaxSize, local maxMessageSize): probe-encode with the MAC
placeholder + a small seal margin, GetBulk trims (RAT-2: never tooBig),
everything else degrades to the empty-bindings tooBig alternate; the §4.2.5
Set pre-check runs against the same limit. Access: authenticated users read;
`allowWrite` gates Sets (denied → noAccess@1).

Evidence: test_agent.cpp v3* (codec-primitive scripted manager: discovery
seeds identity only, signed serve, authPriv round trip, wrong key →
wrongDigests + no response, downgrade refused, read-only user, coexistence
with communities) and tests/interop/test_interop_v3agent.cpp (live pysnmp
manager vs the REAL agent: noAuthNoPriv/authNoPriv-MD5/authNoPriv-SHA1/
authPriv-SHA1-AES128/authPriv-MD5-DES all green, wrong-key and unknown-user
negatives, post-attack survival).
