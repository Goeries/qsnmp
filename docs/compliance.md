# qsnmp RFC compliance checklist

Normative reference for implementation and the QA gate for tasks #7/#8.
Each row carries a stable ID — cite it in commits, reviews, and deviation
reports. Status legend:

| symbol | meaning |
|--------|---------|
| ☐ | not yet verified (implementation or test missing) |
| ✔ | verified by a test (test name in Notes) |
| ✘ | verified deviation — file a task, do not ship |
| n/a | requirement does not apply to qsnmp's role/scope |

Scope: SNMPv1 (RFC 1157), SNMPv2c protocol operations (RFC 3416),
transport mappings (RFC 3417), v1/v2c coexistence (RFC 3584). SNMPv3/USM
(task #6) will get its own section when it lands.

Source texts cached at `/tmp/qsnmp-research/rfcs/` (fetch from
rfc-editor.org if wiped).

---

## 1. Message and PDU wire format — RFC 3416 §3, RFC 1157 §4

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| WF-1 | Message = SEQUENCE { version INTEGER, community OCTET STRING, data PDUs }; version value 0 = SNMPv1, 1 = SNMPv2c | 1157 §4; 3584 §5.1 | ☐ | |
| WF-2 | PDU tags: GetRequest [0], GetNextRequest [1], Response [2], SetRequest [3], v1 Trap [4], GetBulkRequest [5], InformRequest [6], SNMPv2-Trap [7], Report [8] — all context-class IMPLICIT | 3416 §3; 1157 §4 | ☐ | [4] only valid in v1 messages; [5]-[8] only in v2c |
| WF-3 | PDU = SEQUENCE { request-id INTEGER, error-status INTEGER, error-index INTEGER, variable-bindings } | 3416 §3 | ☐ | request-id range is INTEGER (-2147483648..2147483647); the RFC text "(-214783648..214783647)" is a known typo (errata) |
| WF-4 | BulkPDU = SEQUENCE { request-id, non-repeaters INTEGER (0..max-bindings), max-repetitions INTEGER (0..max-bindings), variable-bindings } — structurally identical to PDU | 3416 §3 | ☐ | |
| WF-5 | VarBind = SEQUENCE { name OBJECT IDENTIFIER, CHOICE { value ObjectSyntax, unSpecified NULL, noSuchObject [0] IMPLICIT NULL, noSuchInstance [1] IMPLICIT NULL, endOfMibView [2] IMPLICIT NULL } } | 3416 §3 | ☐ | exception markers valid only in Response-PDUs |
| WF-6 | Application types: IpAddress [APP 0] OCTET STRING (SIZE(4)); Counter32 [APP 1]; Unsigned32/Gauge32 [APP 2]; TimeTicks [APP 3]; Opaque [APP 4]; Counter64 [APP 6] | 3416 §3 | ☐ | matches smoke test typedefs |
| WF-7 | Value ranges enforced on decode: Counter32/Gauge32/Unsigned32/TimeTicks 0..2^32-1; Counter64 0..2^64-1; integer-value −2^31..2^31−1 | 3416 §3 | ☐ | out-of-range = parse error, not silent truncation |
| WF-8 | OCTET STRING values in ObjectSyntax limited to 65535 octets | 3416 §3 (SimpleSyntax) | ☐ | |
| WF-9 | OBJECT IDENTIFIER values: max 128 sub-identifiers, each ≤ 2^32−1 | 3416 §4.1 | ☐ | enforce on both encode and decode |
| WF-10 | error-status enum: noError(0) .. inconsistentName(18) per RFC 3416; v1 uses only 0–5 | 3416 §3; 1157 §4.1.1 | ☐ | |
| WF-11 | Counter64 MUST NOT appear anywhere in an SNMPv1 message; a received v1 message containing one is ill-formed | 3584 §4.2.2.1 | ☐ | see RB-7 for required discard behavior |
| WF-12 | Report-PDU [8]: decode without error; semantics undefined for v1/v2c — never originate one | 3416 §3 | ☐ | needed later for v3 |
| WF-13 | v1 Trap-PDU = SEQUENCE { enterprise OID, agent-addr NetworkAddress, generic-trap INTEGER(0..6), specific-trap INTEGER, time-stamp TimeTicks, variable-bindings } | 1157 §4.1.6 | ☐ | NetworkAddress = [APP 0] IpAddress (RFC 1155) |
| WF-14 | All ignored PDU fields must still carry valid ASN.1 syntax/encoding (e.g. error-status/error-index in requests; value field in get-class requests, NULL recommended/unSpecified) | 3416 §4.2; 1157 §4.1.1 | ☐ | |

## 2. Transport mapping — RFC 3417 §2–3

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| TM-1 | Each message serialized with BER onto a single UDP datagram (serialization algorithm of RFC 3417 §8); one message per datagram, no spanning | 3417 §3.1; 3416 §2.4 | ☐ | |
| TM-2 | Command responder (Agent) listens on UDP 161 by default; notification receiver listens on UDP 162 by default — both configurable | 3417 §3.2; 1157 §4 | ☐ | tests use ephemeral ports |
| TM-3 | Must accept messages up to and including 484 octets; SHOULD accept ≥ 1472; larger encouraged | 3417 §3.2 | ☐ | receive buffer must be ≥ max datagram, no truncated reads |
| TM-4 | Never generate a message exceeding the receiver's stated/assumed max message size | 3416 §2.3 | ☐ | |
| TM-5 | GetBulk callers should bound max-repetitions to limit fragmentation risk | 3416 §2.3 | ☐ | Manager API guidance, not hard fail |
| TM-6 | Response message MUST be sent from the same transport address (IP+port) the request was sent to | 1157 §4.1 step 4 | ☐ | matters on multi-homed hosts; bind reply socket accordingly |

## 3. Common protocol constructs — RFC 3416 §4.1, RFC 1157 §4.1.1

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| CC-1 | Response request-id echoes the request's request-id exactly | 3416 §4.1 | ☐ | byte-exact check in interop suite |
| CC-2 | Manager correlates responses to outstanding requests by request-id (multiple in flight) | 3416 §4.1 | ☐ | task #3 correlation layer |
| CC-3 | Retransmission MAY reuse request-id; RECOMMENDED to use a fresh request-id per retransmission (RTT measurement) | 3416 §4.1 | ☐ | document Manager's choice |
| CC-4 | error-index identifies the failing var-bind, 1-based; 0 when error-status is 0 or tooBig | 3416 §4.1, §4.2.x | ☐ | |
| CC-5 | Support as many var-binds as fit the max message size, capped at max-bindings (2147483647) | 3416 §4.2 | ☐ | |
| CC-6 | Manager must accept and surface noSuchName/badValue/readOnly error-status (v1 legacy codes) even on v2c sessions (proxy compatibility) | 3416 §4.2.4 | ☐ | |
| CC-7 | When error-status ≠ 0, value fields in the response var-bind list are ignored by the receiver | 3416 §4.2.4 | ☐ | |

## 4. Agent: GetRequest processing

### 4a. SNMPv2c — RFC 3416 §4.2.1

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-GET-1 | Exact name match → value returned in same position | 3416 §4.2.1 (1) | ☐ | |
| V2-GET-2 | No matching object prefix → noSuchObject exception (per var-bind, error-status stays 0) | 3416 §4.2.1 (2) | ☐ | |
| V2-GET-3 | Object exists, instance doesn't → noSuchInstance exception | 3416 §4.2.1 (3) | ☐ | |
| V2-GET-4 | Other failure → genErr with error-index of failing var-bind | 3416 §4.2.1 | ☐ | |
| V2-GET-5 | Success → error-status noError, error-index 0 | 3416 §4.2.1 | ☐ | |
| V2-GET-6 | Response too big for local constraint or originator max → alternate Response: same request-id, tooBig, error-index 0, EMPTY var-bind list; if even that doesn't fit, silently drop (snmpSilentDrops) | 3416 §4.2.1 | ☐ | |

### 4b. SNMPv1 — RFC 1157 §4.1.2

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V1-GET-1 | Name not available for get in MIB view → noSuchName, error-index = position, var-binds echoed unchanged | 1157 §4.1.2 (1) | ☐ | |
| V1-GET-2 | Aggregate type (non-leaf) named → noSuchName | 1157 §4.1.2 (2) | ☐ | |
| V1-GET-3 | Response exceeds local limit → tooBig, error-index 0 | 1157 §4.1.2 (3) | ☐ | v1 keeps var-binds in tooBig response per "identical form"; differs from v2c empty list |
| V1-GET-4 | Other retrieval failure → genErr with index | 1157 §4.1.2 (4) | ☐ | |
| V1-GET-5 | Success → noError(0), error-index 0, values filled in | 1157 §4.1.2 | ☐ | |

## 5. Agent: GetNextRequest processing

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-NEXT-1 | Each var-bind → first lexicographic successor's name+value | 3416 §4.2.2 (1) | ☐ | |
| V2-NEXT-2 | No successor → endOfMibView exception, name echoed from request | 3416 §4.2.2 (2) | ☐ | |
| V2-NEXT-3 | Other failure → genErr + index; success → noError/0 | 3416 §4.2.2 | ☐ | |
| V2-NEXT-4 | tooBig fallback identical to V2-GET-6 | 3416 §4.2.2 | ☐ | |
| V2-NEXT-5 | Table traversal: successor ordering is over names of ALL accessible variables (column wrap, table exit per example) | 3416 §4.2.2.1 | ☐ | walk interop test |
| V1-NEXT-1 | v1: name with no lexicographic successor → noSuchName + index, var-binds echoed | 1157 §4.1.3 (1) | ☐ | |
| V1-NEXT-2 | v1: tooBig/genErr rules as in V1-GET-3/4; success per §4.1.3 | 1157 §4.1.3 | ☐ | |

## 6. Agent: GetBulkRequest processing — RFC 3416 §4.2.3 (v2c only)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-BULK-1 | N = min(non-repeaters, #varbinds); M = max-repetitions; R = max(#varbinds − N, 0); response has up to N + M·R var-binds | 3416 §4.2.3 | ☐ | |
| V2-BULK-2 | First N var-binds: single getnext semantics (successor or endOfMibView) | 3416 §4.2.3 (1)(2) | ☐ | |
| V2-BULK-3 | Repeaters: (N + (i−1)·R + r)-th response var-bind = i-th successor of request var-bind N+r; endOfMibView when exhausted, name = last successor or request name | 3416 §4.2.3 | ☐ | response ordering is row-major: one full pass over all R repeaters per iteration |
| V2-BULK-4 | Response may be truncated (whole var-binds only, from the end) to fit message-size constraints; truncation count unrelated to N/M/R | 3416 §4.2.3 (1) | ☐ | NO tooBig error for bulk size overflow — truncate instead |
| V2-BULK-5 | May truncate after iteration i if all var-binds of that iteration are endOfMibView | 3416 §4.2.3 (2) | ☐ | |
| V2-BULK-6 | May terminate early under excessive processing time, but at least one repetition completed | 3416 §4.2.3 (3) | ☐ | |
| V2-BULK-7 | Negative non-repeaters/max-repetitions: fields are INTEGER (0..max-bindings); treat out-of-range robustly (see RB section) | 3416 §3 | ☐ | pysnmp/net-snmp treat negatives as 0 — match common practice, document |
| V2-BULK-8 | genErr handling: error-index refers to the ORIGINAL request var-bind position | 3416 §4.2.3 | ☐ | |
| V2-BULK-9 | GetBulk in a v1 message is invalid; agent must not process it as v1 (see RB-8) | 3584 §4.1/§4.2.1 | ☐ | |

## 7. Agent: SetRequest processing

### 7a. SNMPv2c — RFC 3416 §4.2.5 (two-phase, validation order is normative)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-SET-1 | Pre-check: if even a maximal-size Response wouldn't fit → tooBig alternate response, processing terminates BEFORE any validation | 3416 §4.2.5 | ☐ | |
| V2-SET-2 | Validation order per var-bind (first failure wins): (1) noAccess (2) notWritable (3) wrongType (4) wrongLength (5) wrongEncoding (6) wrongValue (7) noCreation (8) inconsistentName (9) notWritable [exists, unmodifiable] (10) inconsistentValue (11) resourceUnavailable (12) genErr | 3416 §4.2.5 (1)–(12) | ☐ | exact error-status choice + ordering is the conformance test |
| V2-SET-3 | All validations pass → commit phase; assignments are as-if-simultaneous | 3416 §4.2.5 | ☐ | |
| V2-SET-4 | Same variable named twice with different values → assignment implementation-specific (must not crash) | 3416 §4.2.5 | ☐ | |
| V2-SET-5 | Commit failure → undo all other assignments, commitFailed + index | 3416 §4.2.5 | ☐ | |
| V2-SET-6 | Undo impossible → undoFailed, error-index 0 | 3416 §4.2.5 | ☐ | last resort only |
| V2-SET-7 | Success → noError/0; SET responses never carry exception values | 3416 §4.2.5; 3584 §4.2.2.2 | ☐ | |

### 7b. SNMPv1 — RFC 1157 §4.1.5

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V1-SET-1 | Object not available for set in MIB view → noSuchName + index | 1157 §4.1.5 (1) | ☐ | |
| V1-SET-2 | Type/length/value inconsistent → badValue + index | 1157 §4.1.5 (2) | ☐ | |
| V1-SET-3 | tooBig per local limit; genErr otherwise; success → noError/0, as-if-simultaneous assignment | 1157 §4.1.5 (3)(4) | ☐ | |

## 8. Agent: notifications — RFC 3416 §4.2.6–4.2.7, RFC 1157 §4.1.6

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| NT-1 | SNMPv2-Trap var-binds: sysUpTime.0 first, snmpTrapOID.0 second, then OBJECTS-clause vars in order | 3416 §4.2.6 | ☐ | |
| NT-2 | InformRequest var-binds: same first-two rule; sender expects a Response | 3416 §4.2.7 | ☐ | |
| NT-3 | Inform receiver: deliver to application, reply with Response echoing request-id and var-binds, noError/0 (after tooBig pre-check as in V2-SET-1) | 3416 §4.2.7 | ☐ | Manager-side duty in qsnmp |
| NT-4 | v1 Trap-PDU fields populated per RFC 1157: enterprise, agent-addr, generic-trap(0–6), specific-trap, time-stamp, var-binds | 1157 §4.1.6 | ☐ | |
| NT-5 | linkDown/linkUp traps carry ifIndex of affected interface as first var-bind | 1157 §4.1.6.3/4 | ☐ | n/a if qsnmp never originates these itself — API must allow it |
| NT-6 | Must be able to generate authenticationFailure trap AND to suppress it via configuration | 1157 §4.1.6.5 | ☐ | suppression default recommended |
| NT-7 | Traps are unconfirmed (no response ever sent); informs are confirmed | 3416 §4.2.6/7 | ☐ | |

## 9. v1/v2c coexistence — RFC 3584 (BCP 74)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| CX-1 | Manager MUST downgrade GetBulk → GetNext when sending via SNMPv1 (drop non-repeaters/max-repetitions, zero error fields) | 3584 §4.2.1 | ☐ | or reject at API level with clear error — decide and document |
| CX-2 | Agent answering a v1 request MUST NOT return any Counter64 var-bind | 3584 §4.2.2.1 | ☐ | pysnmp reference behavior captured in harness selftest |
| CX-3 | v1 Get naming a Counter64 instance → noSuchName + index | 3584 §4.2.2.1 | ☐ | |
| CX-4 | v1 GetNext skips Counter64 instances entirely (as if not in view); if nothing else remains → noSuchName | 3584 §4.2.2.1 | ☐ | verified against pysnmp agent in selftest.py |
| CX-5 | v1 request containing a Counter64 VALUE is ill-formed: discard, NO response, increment snmpInASNParseErrs | 3584 §4.2.2.1 | ☐ | robustness corpus case |
| CX-6 | v1 response mapping: noSuchObject/noSuchInstance → noSuchName; endOfMibView → noSuchName; error-index = position of exception var-bind; request var-bind list echoed verbatim | 3584 §4.2.2.2, §4.2.2.3/4 | ☐ | |
| CX-7 | v2→v1 error-status mapping table: wrongValue/wrongEncoding/wrongType/wrongLength/inconsistentValue → badValue; noAccess/notWritable/noCreation/inconsistentName/authorizationError → noSuchName; resourceUnavailable/commitFailed/undoFailed → genErr; noError/tooBig/genErr unchanged | 3584 §4.4 | ☐ | |
| CX-8 | v1 error responses (any non-noError status): var-bind list of response = var-bind list of request, exactly | 3584 §4.2.2.3–5; 1157 §4.1 | ☐ | |
| CX-9 | v1→v2 notification translation: sysUpTime ← time-stamp; snmpTrapOID per generic-trap table (standard traps 1.3.6.1.6.3.1.1.5.1–6) or enterprise.0.specific for enterpriseSpecific(6) | 3584 §3.1 | ☐ | |
| CX-10 | v2→v1 notification translation: enterprise/agent-addr/generic-trap/specific-trap/time-stamp derivation rules; Counter64 in var-binds ⇒ cannot translate, do not send via v1 | 3584 §3.2 | ☐ | |
| CX-11 | v1 error codes not used in v2c responses (except proxy); v2c exceptions never in v1 responses | 3584 §4.2.2 | ☐ | |

## 10. Robustness — malformed datagram behavior (task #8 corpus)

Normative anchors: RFC 1157 §4.1 receive steps 1–4; RFC 3416 §4.2 ("all
components ... must have valid ASN.1 syntax and encoding"); RFC 3584
§4.2.2.1. Blanket rule: **the agent and manager must never crash, hang,
allocate unboundedly, or send a response to an undecodable message.**

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| RB-1 | Undecodable Message (truncated TLV, garbage, bad tag, length overrun) → silent discard, no response, count snmpInASNParseErrs | 1157 §4.1 step 1 | ☐ | corpus: truncation at every byte offset of a valid message |
| RB-2 | Unknown/unsupported version → silent discard (snmpInBadVersions) | 1157 §4.1 step 2 | ☐ | corpus: version 2, 3 (when v3 absent), 99, negative, huge |
| RB-3 | Unknown community → discard, optionally authenticationFailure trap, never an error response (snmpInBadCommunityNames) | 1157 §4.1 step 3 | ☐ | verified pysnmp drops silently (selftest "wrong community times out") |
| RB-4 | PDU layer parse failure after Message parse OK → silent discard | 1157 §4.1 step 4 | ☐ | corpus: valid wrapper, corrupt PDU body |
| RB-5 | Huge/absurd BER lengths (e.g. 0x84 FF FF FF FF), nesting depth bombs, indefinite length (forbidden in BER for SNMP primitives per definite-length serialization) → bounded-memory rejection | 3417 §3.1 | ☐ | reuse asn1 fuzz corpus approach; deterministic with g++-14 |
| RB-6 | Oversized OIDs (>128 subids, subid > 2^32−1), oversized OCTET STRING (>65535 in ObjectSyntax) → parse error path, no crash | 3416 §3, §4.1 | ☐ | |
| RB-7 | v1 message containing Counter64 anywhere → discard, no response | 3584 §4.2.2.1 | ☐ | duplicate of CX-5, listed here for the corpus |
| RB-8 | PDU type invalid for message version (GetBulk/Inform/v2-Trap/Report in v1 message; v1 Trap [4] in v2c message) → discard or report per processing model; never process as valid | 3584 §4.1, §5.2.1 | ☐ | |
| RB-9 | Manager: Response with unknown request-id → discard silently, no callback fired | 3416 §4.1 | ☐ | corpus: reply spoofing with wrong id |
| RB-10 | Manager: Response from unexpected source address/port → discard (anti-spoofing; correlate on (request-id, peer)) | 1157 §4.1 step 4 | ☐ | document policy |
| RB-11 | Manager: duplicate Response to one request → second copy ignored | 3416 §4.1 | ☐ | |
| RB-12 | Manager: malformed Response (bad types in var-binds, exception markers in requests, error-index out of range) surfaces as decode error, not UB | 3416 §4.2 | ☐ | |
| RB-13 | Empty datagram, 1-byte datagram, datagram larger than 64 KiB reassembled UDP max → graceful rejection | 3417 §3.2 | ☐ | |
| RB-14 | Trailing garbage after a well-formed Message in the same datagram → policy: reject (strict) — one message per datagram | 3417 §3.1 | ☐ | decide + document; net-snmp ignores trailing bytes, pysnmp rejects |

## 11. Counters (RFC 3418 instrumentation hooks)

Not hard requirements for a library, but the discard paths above
reference them; qsnmp should expose hooks or counters so applications can
implement SNMP-GROUP conformance later: snmpInASNParseErrs,
snmpInBadVersions, snmpInBadCommunityNames, snmpInBadCommunityUses,
snmpSilentDrops, snmpInTooBig, snmpProxyDrops. Status: ☐ design decision
pending (team-lead).

---

## Appendix A — observed pysnmp 7.1.27 deviations (interop baseline)

The interop harness (task #7) uses pysnmp as the reference peer. Known
places where pysnmp itself deviates from the RFCs — do NOT calibrate
qsnmp against these:

1. **SET with mismatched type is accepted and coerced** instead of
   answering wrongType(7) (RFC 3416 §4.2.5 (3)). Observed: SET
   Integer32(1) on an OctetString scalar stores OctetString("1").
   Consequence: V2-SET-2 type checks must be tested qsnmp-agent-side
   (pysnmp manager → qsnmp agent), not against the pysnmp agent.
   Reproduce: `harness-proto/selftest.py` case "v2c set wrong type".

(More entries will be added as the interop matrix grows.)

## Appendix B — verification map

- Interop matrix (task #7): `tests/interop/` — pysnmp agent ↔ qsnmp
  manager and qsnmp agent ↔ pysnmp manager, v1+v2c ×
  get/getnext/getbulk/set/walk/trap/inform. Prototypes proven standalone
  in `/tmp/qsnmp-research/harness-proto/` (40/40 self-test cases).
- Robustness corpus (task #8): deterministic malformed-datagram tests
  (§10) compiled with g++-14, modeled on the asn1 repo's fuzz corpus.
- Byte-exactness: known-answer encodings (see `smoke/snmp_smoke.cpp`)
  plus pyasn1 0.4.8 structural decode validation of qsnmp-encoded
  messages.
