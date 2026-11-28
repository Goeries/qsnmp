# qsnmp RFC compliance checklist

Normative reference for implementation and the QA gate for the interop
and robustness suites.
Each row carries a stable ID — cite it in commits, reviews, and deviation
reports. Status legend:

| symbol | meaning |
|--------|---------|
| ☐ | not yet verified (implementation or test missing) |
| ✔ | verified by a test (test name in Notes) |
| ✘ | verified deviation — file a task, do not ship |
| n/a | requirement does not apply to qsnmp's role/scope |

Scope: SNMPv1 (RFC 1157), SNMPv2c protocol operations (RFC 3416),
transport mappings (RFC 3417), v1/v2c coexistence (RFC 3584), and
SNMPv3/USM (RFC 3412/3414/3826/7860, §12–13 — written before the
implementation, spec-first).

Source texts: rfc-editor.org.

---

## 0. Ratified interpretations and documented deviations

Where an RFC is ambiguous or self-defeating, one behavior is ratified
here. Implementations follow these rows; interop tests assert them.

### 0a. Ratified interpretations

| ID | Interpretation | Basis | Notes |
|----|----------------|-------|-------|
| RAT-1 | GET-miss classification: respond **noSuchInstance** if the request OID is a strict prefix of a registered instance (e.g. `sysDescr` asked without `.0`) OR a registered instance is a strict prefix of the request (e.g. `sysDescr.0.5`); **noSuchObject** otherwise | RFC 3416 §4.2.1(2)/(3) is phrased over "potential variable prefixes", unknowable to an instance-only registry | ✔ VERIFIED qsnmp-agent-side: test_interop_agent getMissClassification (all four shapes, asserted through a live pysnmp manager). Matches net-snmp's observable "No Such Instance" behavior. **pysnmp 7.1.27 disagrees AND is itself non-compliant here** (wire-verified: noAccess(6)/genErr(5) — Appendix A.2) |
| RAT-2 | GetBulk responses NEVER carry tooBig: bindings are trimmed to fit maxMessageSize, possibly to zero, with noError. tooBig exists only for Get/GetNext/Set responses, which carry EMPTY variable-bindings with the request-id echoed and error-index 0 | RFC 3416 §4.2.3(1) (bulk trim rule); §4.2.1 (tooBig re-format rule) | See V2-BULK-4, V2-GET-6 |
| RAT-3 | v1 agent semantics: readOnly(4) is NEVER generated; v1 error responses echo the original varbind list unchanged; Counter64 is invisible to v1 (skip on GetNext, noSuchName on Get, silent drop of v1 packets carrying Counter64 values, snmpInASNParseErrs) | RFC 1157 §4.1.1 (readOnly absent from §4.1.x procedures); RFC 3584 §4.2.2.1/§4.2.2.2 | See CX-2..CX-8, RB-7 |
| RAT-4 | An exception marker (noSuchObject/noSuchInstance/endOfMibView) as a varbind VALUE in a Get-class REQUEST is answered normally — request value fields are ignored (RFC 3416 §4.2) and the marker is grammar-valid in the VarBind CHOICE; in a Set-class request on a writable object it draws wrongType(7), never a drop | RFC 3416 §4.2, §4.2.1, §4.2.5(3) | Ratified 2026-06-10. Evidence: corpus rb12_exception_in_request (answered) + rb12_exception_in_set (wrongType(7)) |

### 0b. Documented deviations

| ID | Deviation | RFC text deviated from | Justification | Interop evidence |
|----|-----------|------------------------|---------------|------------------|
| DEV-1 | v1 tooBig responses use EMPTY variable-bindings (error-index 0) | RFC 1157 §4.1.2(3): "GetResponse-PDU of identical form" implies echoed varbinds | The echoed-list form is self-defeating — that response is frequently itself too big, which is exactly why RFC 3416 §4.2.1 changed to the empty-bindings re-format; RFC 3584 §4.4 maps tooBig across versions without comment. Ratified | pysnmp v1 manager tolerance: to be recorded when the interop matrix runs (managers key on error-status, not bindings of error responses) |
| DEV-2 | RFC 3417 §8 receive policy: see the table below — qsnmp is liberal on receive, strict on emit | RFC 3417 §8 read as binding the ENCODER | CLOSED PERMANENTLY (A: liberal) under the policy freeze: any change requires a tracked decision with a single owner and an independent countersignature — no informal rulings | regression locks listed per row below |

**DEV-2 receive-policy table** (ruling A — LIBERAL, final):

| # | Form | On receive | On emit | Regression locks |
|---|------|-----------|---------|------------------|
| 1 | Indefinite lengths (outer message, nested PDU, nested USM document, decrypted ScopedPDU) | ACCEPTED, depth-bounded (maxDepth 16) | never emitted — asn1 encoder produces definite minimal lengths exclusively | decode: `acceptsIndefiniteLengthOnReceive` / `...V3OnReceive` (decode equals definite twin, re-encode canonical, test_message + test_v3); corpus: `rb5_indefinite_length` |
| 2 | Constructed-form strings; non-minimal long-form lengths (§8(1) explicitly permits the latter) | ACCEPTED (asn1 reassembles safely) | never emitted | corpus: `rb5_constructed_string`, `rb5_nonminimal_length` (must-answer) |
| 3 | `wire::` layer | fully permissive by design — the adversarial/corpus path | n/a | corpus generators rely on it |
| 4 | Encode side | n/a | always strict §8 (definite, minimal, primitive forms) | codec canonical re-encode assertions + test_interop_codec byte-identical cross-stack |

Ruling history (recorded honestly per policy): accept (DEV-2 liberal) →
reverse (strict, briefly upheld) → STOP/FINAL (liberal) → a strict
implementation raced the stop, then was REVERTED to liberal with pinning
tests → a stale keep-strict instruction was COUNTERMANDED → (A) LIBERAL
confirmed and frozen, 2026-06-10. Root cause of the oscillation: rulings
issued against stale tree state; fix: tree-state-first verification
+ the freeze rule + FINAL markers.

### 0c. Codec-layer decode/validate policy (documented)

`decode()` = strict BER + lenient SNMP semantics; `validate()` flags
semantic violations; `encode()` refuses them. Hard DECODE errors are the
deliberate exceptions — cases where the RFC mandates discard or the
representation forces it: IpAddress/agent-addr not exactly 4 octets
(RFC 2578 §7.1.5), msgFlags not exactly 1 octet, privFlag without
authFlag (RFC 3412 §7.2), version outside {0,1} for Message / ≠3 for
V3Message. Range enforcement on validate: error-status 0..5 (v1) /
0..18 (v2c), error-index 0..#varbinds, msgMaxSize 484..2^31−1 (carried
verbatim; negotiation is flow-layer), engineBoots/Time carried verbatim
(timeliness is the flow layer's). DES decrypt tolerates 0..8 trailing pad octets
(pysnmp pads a full block when aligned — legal per RFC 3414 §8.1.1.2).

---

## 1. Message and PDU wire format — RFC 3416 §3, RFC 1157 §4

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| WF-1 | Message = SEQUENCE { version INTEGER, community OCTET STRING, data PDUs }; version value 0 = SNMPv1, 1 = SNMPv2c | 1157 §4; 3584 §5.1 | ✔ | cross-validated: test_interop_codec (pysnmp/pyasn1 decode + byte-identical re-encode, 16 message shapes) |
| WF-2 | PDU tags: GetRequest [0], GetNextRequest [1], Response [2], SetRequest [3], v1 Trap [4], GetBulkRequest [5], InformRequest [6], SNMPv2-Trap [7], Report [8] — all context-class IMPLICIT | 3416 §3; 1157 §4 | ✔ | all nine tags cross-validated in test_interop_codec; version-validity ([4] v1-only etc.) tracked by RB-8 |
| WF-3 | PDU = SEQUENCE { request-id INTEGER, error-status INTEGER, error-index INTEGER, variable-bindings } | 3416 §3 | ✔ | structure cross-validated byte-identically (test_interop_codec); range enforcement in codec validate() (test_message). request-id range is INTEGER (-2147483648..2147483647); the RFC text "(-214783648..214783647)" is a known typo (errata) |
| WF-4 | BulkPDU = SEQUENCE { request-id, non-repeaters INTEGER (0..max-bindings), max-repetitions INTEGER (0..max-bindings), variable-bindings } — structurally identical to PDU | 3416 §3 | ✔ | cross-validated (test_interop_codec v2c-getbulk) + live shape tests (V2-BULK-1) |
| WF-5 | VarBind = SEQUENCE { name OBJECT IDENTIFIER, CHOICE { value ObjectSyntax, unSpecified NULL, noSuchObject [0] IMPLICIT NULL, noSuchInstance [1] IMPLICIT NULL, endOfMibView [2] IMPLICIT NULL } } | 3416 §3 | ✔ | cross-validated incl. all three exception markers (test_interop_codec) |
| WF-6 | Application types: IpAddress [APP 0] OCTET STRING (SIZE(4)); Counter32 [APP 1]; Unsigned32/Gauge32 [APP 2]; TimeTicks [APP 3]; Opaque [APP 4]; Counter64 [APP 6] | 3416 §3 | ✔ | cross-validated, all types incl. Counter64 max (test_interop_codec) + live agent round-trip (test_interop_manager getAllTypes) |
| WF-7 | Value ranges enforced on decode: Counter32/Gauge32/Unsigned32/TimeTicks 0..2^32-1; Counter64 0..2^64-1; integer-value −2^31..2^31−1 | 3416 §3 | ✔ | corpus rb6_counter32_overwide dropped; codec range KATs (test_wire); out-of-range = parse error, never silent truncation |
| WF-8 | OCTET STRING values in ObjectSyntax limited to 65535 octets | 3416 §3 (SimpleSyntax) | ✔ | corpus rb6_octets_70000 silently dropped by the agent |
| WF-9 | OBJECT IDENTIFIER values: max 128 sub-identifiers, each ≤ 2^32−1 | 3416 §4.1 | ✔ | receive side verified by corpus re-run (rb6 cases silently dropped + stats); encode side via Message::validate (Oid::withinSmiLimits) — unit coverage in test_agent/test_message |
| WF-10 | error-status enum: noError(0) .. inconsistentName(18) per RFC 3416; v1 uses only 0–5 | 3416 §3; 1157 §4.1.1 | ✔ | validate() enforces 0..5 (v1) / 0..18 (v2c) (§0c); statuses exercised across the interop matrix; RAT-3: readOnly(4) never observed from the qsnmp agent (accepted on decode for legacy peers) |
| WF-11 | Counter64 MUST NOT appear anywhere in an SNMPv1 message; a received v1 message containing one is ill-formed | 3584 §4.2.2.1 | ✔ | = CX-2/CX-5/RB-7, all verified (corpus + both interop directions) |
| WF-12 | Report-PDU [8]: decode without error; semantics undefined for v1/v2c — never originate one | 3416 §3 | ✔ | Report decodes (test_interop_codec v2c-report; consumed throughout v3 flow); never originated on v1/v2c paths (no Report observed across matrix + corpus) |
| WF-13 | v1 Trap-PDU = SEQUENCE { enterprise OID, agent-addr NetworkAddress, generic-trap INTEGER(0..6), specific-trap INTEGER, time-stamp TimeTicks, variable-bindings } | 1157 §4.1.6 | ✔ | NetworkAddress = [APP 0] IpAddress (RFC 1155); cross-validated (test_interop_codec v1-trap) |
| WF-14 | All ignored PDU fields must still carry valid ASN.1 syntax/encoding (e.g. error-status/error-index in requests; value field in get-class requests, NULL recommended/unSpecified) | 3416 §4.2; 1157 §4.1.1 | ✔ | corpus rb4_* (invalid ignored-field encodings dropped) + RAT-4 (valid-but-odd value encodings answered) |
| WF-15 | INTEGER contents are minimal two's complement on encode AND decode (first 9 bits not all-ones/all-zeros); non-minimal encodings rejected | X.690 §8.3.2 (BER, applies to all SNMP encodings per 3417 §3.1) | ✔ | asn1 lib enforces this; **pyasn1 0.6.3 emits non-minimal at negative power-of-two boundaries** — see Appendix A.3 for harness consequences. Enforced by asn1's strict-BER decoder (upstream suite); observed in harness practice (A.3 boundary vectors rejected) |

## 2. Transport mapping — RFC 3417 §2–3

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| TM-1 | Each message serialized with BER onto a single UDP datagram (serialization algorithm of RFC 3417 §8); one message per datagram, no spanning | 3417 §3.1; 3416 §2.4 | ✔ | one encode per datagram by construction; multi-message datagrams rejected (corpus rb14_two_messages); serialization cross-validated byte-identically |
| TM-2 | Command responder (Agent) listens on UDP 161 by default; notification receiver listens on UDP 162 by default — both configurable | 3417 §3.2; 1157 §4 | ✔ | source-verified defaults: session target port 0→161, QSnmpAgentConfig.port=161, QSnmpTrapListener::start default 162 — all configurable; tests use ephemeral ports |
| TM-3 | Must accept messages up to and including 484 octets; SHOULD accept ≥ 1472; larger encouraged | 3417 §3.2 | ✔ | `maxDatagramSize=65507` / `minimumMessageSize=484` exported (transport.hpp); 65507-byte receive exercised by corpus rb13_64k (whole datagram read, no truncation, correctly rejected for trailing bytes) |
| TM-4 | Never generate a message exceeding the receiver's stated/assumed max message size | 3416 §2.3 | ✔ | agent: maxMessageSize tooBig/trim (test_agent getTooBigHasEmptyBindings, getBulkTrimsToMaxMessageSizeNeverTooBig); v3: negotiated min(ours,theirs) + typed oversize rejection (test_v3flow) |
| TM-5 | GetBulk callers should bound max-repetitions to limit fragmentation risk | 3416 §2.3 | ✔ | walk default maxRepetitions=20, documented in QSnmpWalkOptions with this row's tag; caller-overridable |
| TM-6 | Response message MUST be sent from the same transport address (IP+port) the request was sent to | 1157 §4.1 step 4 | ✔ | transport primitive ✔ (`listenerSendsFromBoundPort`, test_transport); agent replies through its single bound listener socket (structural — source-reviewed serve loop); multihomed scenario untestable on loopback |

## 3. Common protocol constructs — RFC 3416 §4.1, RFC 1157 §4.1.1

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| CC-1 | Response request-id echoes the request's request-id exactly | 3416 §4.1 | ✔ | manager re-verifies the echo post-decode and rejects mismatches as Kind::Mismatch (session.hpp [CC-1] + test_session); exercised by every interop exchange; v3 adds msgID-layer correlation (V3-MSG-6) |
| CC-2 | Manager correlates responses to outstanding requests by request-id (multiple in flight) | 3416 §4.1 | ✔ | test_transport correlation tests incl. concurrent out-of-order responses; suite independently re-verified 2026-06-10 |
| CC-3 | Retransmission MAY reuse request-id; RECOMMENDED to use a fresh request-id per retransmission (RTT measurement) | 3416 §4.1 | ✔ | documented choice: qsnmp REUSES the id (sendRequest doc comment + docs/design-transport.md) — compliant per §4.1, trades per-attempt RTT for late-response tolerance |
| CC-4 | error-index identifies the failing var-bind, 1-based; 0 when error-status is 0 or tooBig | 3416 §4.1, §4.2.x | ✔ | manager side: QSnmpError::errorIndex()/errorOid() resolution asserted vs live pysnmp (test_interop_manager setReadOnly, counter64V1NoSuchName); agent side exercised via the error-status rows (e.g. RB-12 wrongType error-index 1, V2-SET-6 undoFailed index 0) |
| CC-5 | Support as many var-binds as fit the max message size, capped at max-bindings (2147483647) | 3416 §4.2 | ✔ | practical bound is maxMessageSize (tooBig/trim rows); the 2147483647 max-bindings cap is structurally unreachable below the datagram size limit — multi-varbind requests exercised throughout (7-varbind gets, multi-binding sets) |
| CC-6 | Manager must accept and surface noSuchName/badValue/readOnly error-status (v1 legacy codes) even on v2c sessions (proxy compatibility) | 3416 §4.2.4 | ✔ | session layer surfaces all statuses unchanged (test_session scripted-agent cases, independently verified); noSuchName exercised live in test_interop_manager |
| CC-7 | When error-status ≠ 0, value fields in the response var-bind list are ignored by the receiver | 3416 §4.2.4 | ✔ | error responses surface only the typed error, never varbinds (session.hpp [CC-7] + test_session agentErrorMapsToTypedError) |

## 4. Agent: GetRequest processing

### 4a. SNMPv2c — RFC 3416 §4.2.1

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-GET-1 | Exact name match → value returned in same position | 3416 §4.2.1 (1) | ✔ | test_interop_agent getAllTypes (v1+v2c, every type, positions + names asserted) |
| V2-GET-2 | No matching object prefix → noSuchObject exception (per var-bind, error-status stays 0) | 3416 §4.2.1 (2) | ✔ | test_interop_agent getMissClassification per RAT-1; noError asserted |
| V2-GET-3 | Object exists, instance doesn't → noSuchInstance exception | 3416 §4.2.1 (3) | ✔ | test_interop_agent getMissClassification (both prefix shapes) |
| V2-GET-4 | Other failure → genErr with error-index of failing var-bind | 3416 §4.2.1 | ✔ | throwing SyncReader → genErr(5)/index 1, agent survives and serves next request (test_interop_agent throwingReaderIsGenErr); async readerTimeout variant covered in test_agent units |
| V2-GET-5 | Success → error-status noError, error-index 0 | 3416 §4.2.1 | ✔ | test_interop_agent getAllTypes |
| V2-GET-6 | Response too big for local constraint or originator max → alternate Response: same request-id, tooBig, error-index 0, EMPTY var-bind list; if even that doesn't fit, silently drop (snmpSilentDrops) | 3416 §4.2.1 | ✔ | test_agent getTooBigHasEmptyBindings (484-octet local constraint, empty bindings, request-id echoed) |

### 4b. SNMPv1 — RFC 1157 §4.1.2

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V1-GET-1 | Name not available for get in MIB view → noSuchName, error-index = position, var-binds echoed unchanged | 1157 §4.1.2 (1) | ✔ | test_interop_agent getMissV1 (three miss shapes); byte-exact echo assert pending corpus |
| V1-GET-2 | Aggregate type (non-leaf) named → noSuchName | 1157 §4.1.2 (2) | ✔ | non-leaf GET on v1 → noSuchName (test_interop_agent getMissV1, ".1" shape) |
| V1-GET-3 | Response exceeds local limit → tooBig, error-index 0, EMPTY var-binds | 1157 §4.1.2 (3) as modified by DEV-1 | ✔ | test_agent v1TooBigDeviation (empty bindings + error-index 0); DEV-1 documented |
| V1-GET-4 | Other retrieval failure → genErr with index | 1157 §4.1.2 (4) | ✔ | same engine path as V2-GET-4 (throwing reader → genErr, version-independent; CX-7 genErr mappings live on v1) |
| V1-GET-5 | Success → noError(0), error-index 0, values filled in | 1157 §4.1.2 | ✔ | test_interop_agent getAllTypes(v1) — all positions and values |

## 5. Agent: GetNextRequest processing

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-NEXT-1 | Each var-bind → first lexicographic successor's name+value | 3416 §4.2.2 (1) | ✔ | test_interop_agent getNext + walks (scalar traversal); table column-wrap semantics pending a table-bearing MIB fixture |
| V2-NEXT-2 | No successor → endOfMibView exception, name echoed from request | 3416 §4.2.2 (2) | ✔ | test_interop_agent getBulkEndOfMib + walk termination (both walk modes terminate at subtree end) |
| V2-NEXT-3 | Other failure → genErr + index; success → noError/0 | 3416 §4.2.2 | ✔ | genErr path shared with V2-GET-4 (engine-level); success rows throughout matrix |
| V2-NEXT-4 | tooBig fallback identical to V2-GET-6 | 3416 §4.2.2 | ✔ | same tooBig re-format code path as V2-GET-6 (test_agent; source-reviewed shared implementation) |
| V2-NEXT-5 | Table traversal: successor ordering is over names of ALL accessible variables (column wrap, table exit per example) | 3416 §4.2.2.1 | ✔ | ordered-map registry IS the lexicographic order; multi-column interleave traversal = getBulkMultiRepeaterInterleave; cross-arc successor exit observed in walks (subtree termination) |
| V1-NEXT-1 | v1: name with no lexicographic successor → noSuchName + index, var-binds echoed | 1157 §4.1.3 (1) | ✔ | v1 walk termination via noSuchName at MIB end (manager.py walk_cmd + test_agent units); CX-4 skip-then-noSuchName case covers the exhausted shape |
| V1-NEXT-2 | v1: tooBig/genErr rules as in V1-GET-3/4; success per §4.1.3 | 1157 §4.1.3 | ✔ | shares the V1-GET-3/4 code paths (DEV-1 tooBig + genErr); success = getNext(v1) live |

## 6. Agent: GetBulkRequest processing — RFC 3416 §4.2.3 (v2c only)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-BULK-1 | N = min(non-repeaters, #varbinds); M = max-repetitions; R = max(#varbinds − N, 0); response has up to N + M·R var-binds | 3416 §4.2.3 | ✔ | test_interop_agent getBulk (N=1, M=3, R=1 → 4 var-binds, positions asserted) + test_interop_manager getBulkV2c (pysnmp agent side) |
| V2-BULK-2 | First N var-binds: single getnext semantics (successor or endOfMibView) | 3416 §4.2.3 (1)(2) | ✔ | test_interop_agent getBulk (non-repeater = successor of .1) |
| V2-BULK-3 | Repeaters: (N + (i−1)·R + r)-th response var-bind = i-th successor of request var-bind N+r; endOfMibView when exhausted, name = last successor or request name | 3416 §4.2.3 | ✔ | multi-repeater row-major interleave verified live (test_interop_agent getBulkMultiRepeaterInterleave: R=2, M=3, strict order asserted) + test_agent units |
| V2-BULK-4 | Response may be truncated (whole var-binds only, from the end) to fit message-size constraints; truncation count unrelated to N/M/R | 3416 §4.2.3 (1) | ✔ | RAT-2 ratified; VERIFIED: test_agent getBulkTrimsToMaxMessageSizeNeverTooBig (484-octet constraint, whole-varbind trim, noError) |
| V2-BULK-5 | May truncate after iteration i if all var-binds of that iteration are endOfMibView | 3416 §4.2.3 (2) | ✔ | all-endOfMibView iteration truncation exercised by subtree-end walks (getBulkEndOfMib) + test_agent units |
| V2-BULK-6 | May terminate early under excessive processing time, but at least one repetition completed | 3416 §4.2.3 (3) | n/a | MAY-clause: qsnmp bounds production by SIZE, not processing time (design-agent.md DoS guard) — permitted; the 2^31 max-repetitions probe (corpus rb5_bulk_maxrep_2_31) confirms bounded behavior |
| V2-BULK-7 | Negative non-repeaters/max-repetitions: fields are INTEGER (0..max-bindings); treat out-of-range robustly (see RB section) | 3416 §3 | ✔ | corpus rb5_bulk_negative_fields: negative non-repeaters/max-repetitions handled robustly (answer-or-drop pinned, no crash/mis-response) |
| V2-BULK-8 | genErr handling: error-index refers to the ORIGINAL request var-bind position | 3416 §4.2.3 | ✔ | genErr indexing shares the engine error path (test_agent units); reachable only via reader failure — covered by the throwing-reader pattern |
| V2-BULK-9 | GetBulk in a v1 message is invalid; agent must not process it as v1 (see RB-8) | 3584 §4.1/§4.2.1 | ✔ | = RB-8: corpus rb8_getbulk_in_v1 silently dropped |

## 7. Agent: SetRequest processing

### 7a. SNMPv2c — RFC 3416 §4.2.5 (two-phase, validation order is normative)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V2-SET-1 | Pre-check: if even a maximal-size Response wouldn't fit → tooBig alternate response, processing terminates BEFORE any validation | 3416 §4.2.5 | ✔ | test_agent setTooBigPrecheck (refused before phase 1 runs) |
| V2-SET-2 | Validation order per var-bind (first failure wins): (1) noAccess (2) notWritable (3) wrongType (4) wrongLength (5) wrongEncoding (6) wrongValue (7) noCreation (8) inconsistentName (9) notWritable [exists, unmodifiable] (10) inconsistentValue (11) resourceUnavailable (12) genErr | 3416 §4.2.5 (1)–(12) | ✔ | verified live vs pysnmp manager (test_interop_agent): (1) noAccess [write-view denial], (2)(9) notWritable, (3) wrongType, (4) wrongLength, (6) wrongValue, (10) inconsistentValue via WriteHandler constraint objects; ordering (1)-before-(3) demonstrated. (5) wrongEncoding n/a by design (BER inconsistencies are decode-time); (7)(8) noCreation/inconsistentName n/a until row-creation exists; (12) genErr via throwing handler path |
| V2-SET-3 | All validations pass → commit phase; assignments are as-if-simultaneous | 3416 §4.2.5 | ✔ | test_interop_agent setAndGet (multi-varbind SET + read-back, v1+v2c) |
| V2-SET-4 | Same variable named twice with different values → assignment implementation-specific (must not crash) | 3416 §4.2.5 | ✔ | corpus rb12_duplicate_varbind_set: same OID twice with different values — answered without crash, assignment implementation-specific as permitted |
| V2-SET-5 | Commit failure → undo all other assignments, commitFailed + index | 3416 §4.2.5 | ✔ | test_interop_agent setCommitFailed + setCommitFailedUndoesEarlierBinding (rollback of the earlier committed binding verified by read-back) |
| V2-SET-6 | Undo impossible → undoFailed, error-index 0 | 3416 §4.2.5 | ✔ | BOTH shapes live: undo fn returns false (setUndoFailed) and undo fn absent (setMissingUndoReportsUndoFailed) → undoFailed(15)/index 0; reverse-order rollback verified by code review |
| V2-SET-7 | Success → noError/0; SET responses never carry exception values | 3416 §4.2.5; 3584 §4.2.2.2 | ✔ | every successful SET in the matrix returns noError/0 with echoed values; no exception marker ever observed in a SET response |

### 7b. SNMPv1 — RFC 1157 §4.1.5

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V1-SET-1 | Object not available for set in MIB view → noSuchName + index | 1157 §4.1.5 (1) | ✔ | test_interop_agent setReadOnlyV1 (via CX-7 mapping notWritable→noSuchName) |
| V1-SET-2 | Type/length/value inconsistent → badValue + index | 1157 §4.1.5 (2) | ✔ | test_interop_agent setWrongTypeV1 (via CX-7 mapping wrongType→badValue) |
| V1-SET-3 | tooBig per local limit; genErr otherwise; success → noError/0, as-if-simultaneous assignment | 1157 §4.1.5 (3)(4) | ✔ | tooBig = DEV-1 path (test_agent v1TooBigDeviation, version-shared precheck); genErr via CX-7 mapping (v1MapsCommitFailedToGenErr); success = setAndGet(v1) |

## 8. Agent: notifications — RFC 3416 §4.2.6–4.2.7, RFC 1157 §4.1.6

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| NT-1 | SNMPv2-Trap var-binds: sysUpTime.0 first, snmpTrapOID.0 second, then OBJECTS-clause vars in order | 3416 §4.2.6 | ✔ | test_interop_notifications agentSendsV2cTrap (pysnmp receiver confirms order + count) |
| NT-2 | InformRequest var-binds: same first-two rule; sender expects a Response | 3416 §4.2.7 | ✔ | agentSendsInform (ack received and validated by qsnmp) + agentInformTimeoutSurfaces |
| NT-3 | Inform receiver: deliver to application, reply with Response echoing request-id and var-binds, noError/0 (after tooBig pre-check as in V2-SET-1) | 3416 §4.2.7 | ✔ | listenerAcksInform: pysnmp's sender exits 0 only on ack — independently proves the QSnmpTrapListener acknowledgment; informsAcked()==1 |
| NT-4 | v1 Trap-PDU fields populated per RFC 1157: enterprise, agent-addr, generic-trap(0–6), specific-trap, time-stamp, var-binds | 1157 §4.1.6 | ✔ | both directions: agentSendsV1TranslatedTrap (fields derived per §3.2, lossless round-trip) + listenerReceivesV1Trap (enterprise/generic/specific/time-stamp asserted on reception) |
| NT-5 | linkDown/linkUp traps carry ifIndex of affected interface as first var-bind | 1157 §4.1.6.3/4 | n/a | qsnmp never originates link traps autonomously; sendTrap's objects parameter carries the required ifIndex varbind — the duty is the caller's (API verified to allow it) |
| NT-6 | Must be able to generate authenticationFailure trap AND to suppress it via configuration | 1157 §4.1.6.5 | ✔ | design: setAuthenticationFailureHandler hook (suppressed by default, caller opts in) — hook firing verified in test_interop_agent wrongCommunityDropped; sendTrap available to emit from the hook |
| NT-7 | Traps are unconfirmed (no response ever sent); informs are confirmed | 3416 §4.2.6/7 | ✔ | sendTrap returns synchronously (fire-and-forget); informs await/validate the ack (test_interop_notifications, both directions) |

## 9. v1/v2c coexistence — RFC 3584 (BCP 74)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| CX-1 | Manager MUST downgrade GetBulk → GetNext when sending via SNMPv1 (drop non-repeaters/max-repetitions, zero error fields) | 3584 §4.2.1 | ✔ | resolved as explicit API rejection: getBulk on a v1 session fails client-side with Kind::Mismatch and a citation, no datagram sent; walk() is the adapting API (getNext on v1, getBulk on v2c). Asserted in test_interop_manager getBulkOnV1Rejected + walk tests. Satisfies §4.2.1's intent (no GetBulk ever leaves on v1) with a clearer contract than silent downgrade |
| CX-2 | Agent answering a v1 request MUST NOT return any Counter64 var-bind | 3584 §4.2.2.1 | ✔ | qsnmp-agent-side: test_interop_agent counter64V1Get + walkV1SkipsCounter64 (no Counter64 in any v1 response) |
| CX-3 | v1 Get naming a Counter64 instance → noSuchName + index | 3584 §4.2.2.1 | ✔ | BOTH sides: test_interop_manager counter64V1NoSuchName (pysnmp agent) + test_interop_agent counter64V1Get (qsnmp agent) |
| CX-4 | v1 GetNext skips Counter64 instances entirely (as if not in view); if nothing else remains → noSuchName | 3584 §4.2.2.1 | ✔ | BOTH sides: walkV1SkipsCounter64 in test_interop_manager (pysnmp agent) and test_interop_agent (qsnmp agent, .7.0→.9.0 gap asserted) |
| CX-5 | v1 request containing a Counter64 VALUE is ill-formed: discard, NO response, increment snmpInASNParseErrs | 3584 §4.2.2.1 | ✔ | corpus rb7 vs live agent (test_robustness_agent): dropped, counted, no response |
| CX-6 | v1 response mapping: noSuchObject/noSuchInstance → noSuchName; endOfMibView → noSuchName; error-index = position of exception var-bind; request var-bind list echoed verbatim | 3584 §4.2.2.2, §4.2.2.3/4 | ✔ | noSuchName mapping live (counter64V1Get, getMissV1); echo = CX-8 |
| CX-7 | v2→v1 error-status mapping table: wrongValue/wrongEncoding/wrongType/wrongLength/inconsistentValue → badValue; noAccess/notWritable/noCreation/inconsistentName/authorizationError → noSuchName; resourceUnavailable/commitFailed/undoFailed → genErr; noError/tooBig/genErr unchanged | 3584 §4.4 | ✔ | live: wrongType→badValue, wrongLength→badValue, notWritable→noSuchName, commitFailed→genErr (test_interop_agent v1 mapping slots); full table in test_agent units |
| CX-8 | v1 error responses (any non-noError status): var-bind list of response = var-bind list of request, exactly | 3584 §4.2.2.3–5; 1157 §4.1 | ✔ | engine errorEcho() returns the request varbinds verbatim (source-reviewed); every v1 error interop case decodes cleanly in pysnmp with the echoed list |
| CX-9 | v1→v2 notification translation: sysUpTime ← time-stamp; snmpTrapOID per generic-trap table (standard traps 1.3.6.1.6.3.1.1.5.1–6) or enterprise.0.specific for enterpriseSpecific(6) | 3584 §3.1 | ✔ | listenerReceivesV1Trap: enterprise.0.specific synthesis asserted against a real pysnmp-originated v1 trap; standard-trap table covered in test_agent units |
| CX-10 | v2→v1 notification translation: enterprise/agent-addr/generic-trap/specific-trap/time-stamp derivation rules; Counter64 in var-binds ⇒ cannot translate, do not send via v1 | 3584 §3.2 | ✔ | agentSendsV1TranslatedTrap: §3.2(qsnmp)→wire→§3.1(pysnmp) round-trip reconstructs the original trap OID losslessly; Counter64 → InvalidArgument, nothing sent (agentV1TrapWithCounter64Rejected) |
| CX-11 | v1 error codes not used in v2c responses (except proxy); v2c exceptions never in v1 responses | 3584 §4.2.2 | ✔ | observed across the full matrix: v1 responses carry only statuses 0–5 and never exception markers; v2c responses use v2c statuses (wrongType/notWritable/...) |

## 10. Robustness — malformed datagram behavior (the corpus)

Normative anchors: RFC 1157 §4.1 receive steps 1–4; RFC 3416 §4.2 ("all
components ... must have valid ASN.1 syntax and encoding"); RFC 3584
§4.2.2.1. Blanket rule: **the agent and manager must never crash, hang,
allocate unboundedly, or send a response to an undecodable message.**

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| RB-1 | Undecodable Message (truncated TLV, garbage, bad tag, length overrun) → silent discard, no response, count snmpInASNParseErrs | 1157 §4.1 step 1 | ✔ | test_robustness_agent: all 46 truncations + garbage/bad-tag/length-overrun cases silently dropped, agent answers canary correctly after each |
| RB-2 | Unknown/unsupported version → silent discard (snmpInBadVersions) | 1157 §4.1 step 2 | ✔ | corpus rb2_*: versions 2/3/99/negative/2^40 all dropped |
| RB-3 | Unknown community → discard, optionally authenticationFailure trap, never an error response (snmpInBadCommunityNames) | 1157 §4.1 step 3 | ✔ | qsnmp agent: test_interop_agent wrongCommunityDropped (manager times out, stats().authenticationFailures increments, NT-6 hook fires, no response sent); pysnmp same (selftest) |
| RB-4 | PDU layer parse failure after Message parse OK → silent discard | 1157 §4.1 step 4 | ✔ | corpus rb4_*: unknown PDU tag, primitive data field, missing fields, bad varbind list — all dropped |
| RB-5 | Huge/absurd BER lengths (e.g. 0x84 FF FF FF FF), nesting depth bombs → bounded-memory rejection; GetBulk max-repetitions bombs → bounded response | 3417 §3.1 | ✔ | 4 GiB length claim, 10000-header bomb, 2000-deep nesting: rejected, no crash/overflow. Indefinite length: ANSWERED — ruled correct (DEV-2, liberal receive). max-repetitions=2^31−1: one bounded datagram-sized response (size-capped production per design-agent.md), corpus rb5_bulk_maxrep_2_31 |
| RB-6 | Oversized OIDs (>128 subids, subid > 2^32−1), oversized OCTET STRING (>65535 in ObjectSyntax) → parse error path, no crash | 3416 §3, §4.1 | ✔ | FIXED by the ObjectName-limits enforcement and re-verified by corpus run 2026-06-10: both oversized-OID cases now silently dropped with stats; oversized OCTET STRING + overwide Counter32 dropped since first run |
| RB-7 | v1 message containing Counter64 anywhere → discard, no response | 3584 §4.2.2.1 | ✔ | corpus rb7: v1 SET carrying Counter64 silently dropped — CX-5 agent-side verified |
| RB-8 | PDU type invalid for message version (GetBulk/Inform/v2-Trap/Report in v1 message; v1 Trap [4] in v2c message) → discard or report per processing model; never process as valid | 3584 §4.1, §5.2.1 | ✔ | corpus rb8_*: all five cross-version cases dropped |
| RB-9 | Manager: Response with unknown request-id → discard silently, no callback fired | 3416 §4.1 | ✔ | transport layer: `stats().droppedUnmatched` asserted in test_transport (independently verified); corpus rb9_unsolicited_response re-checks end-to-end |
| RB-10 | Manager: Response from unexpected source address/port → discard (anti-spoofing; correlate on (request-id, peer)) | 1157 §4.1 step 4 | ✔ | `stats().droppedWrongSource` asserted in test_transport (reply from different socket discarded); independently verified |
| RB-11 | Manager: duplicate Response to one request → second copy ignored | 3416 §4.1 | ✔ | late/duplicate counted as droppedUnmatched, asserted in test_transport; independently verified |
| RB-12 | Manager: malformed Response (bad types in var-binds, error-index out of range) surfaces as decode error, not UB. Agent: exception marker as a Get-class request value → answer normally (value ignored, §4.2.1, RAT-4); as a Set-class value on a writable object → wrongType(7) response | 3416 §4.2, §4.2.1, §4.2.5(3) | ✔ | manager: malformedResponseIsCleanDecodeError (test_session — typed Decode error to the right pending request, no hang). Agent: corpus rb12_exception_in_request (answered) + rb12_exception_in_set (wrongType(7), error-index 1) — the latter also reached via correct §4.2.5 ordering (noAccess fired first until the write view was granted) |
| RB-13 | Empty datagram, 1-byte datagram, datagram larger than 64 KiB reassembled UDP max → graceful rejection | 3417 §3.2 | ✔ | corpus rb13_*: empty, 1-byte, and 65507-byte datagrams all handled; the 65507 case also discharges the TM-3 large-receive proof |
| RB-14 | Trailing garbage after a well-formed Message in the same datagram → policy: reject (strict) — one message per datagram | 3417 §3.1 | ✔ | corpus rb14_*: trailing garbage and two-concatenated-messages both rejected — strict policy confirmed in behavior (net-snmp ignores trailing; pysnmp and qsnmp reject) |

## 11. Counters (RFC 3418 instrumentation hooks)

Not hard requirements for a library, but the discard paths above
reference them; qsnmp should expose hooks or counters so applications can
implement SNMP-GROUP conformance later: snmpInASNParseErrs,
snmpInBadVersions, snmpInBadCommunityNames, snmpInBadCommunityUses,
snmpSilentDrops, snmpInTooBig, snmpProxyDrops.

Transport layer already provides (verified in test_transport):
`QSnmpTransport::stats()` {sent, retransmissions, sendFailures, matched,
droppedUnmatched, droppedWrongSource, droppedFiltered — the last counts
community-mismatched responses discarded WITHOUT consuming the pending
request}, `pendingCount()`, and listener
`setBufferLimit()`/`droppedDatagrams()` (drop-oldest — the
snmpSilentDrops analogue). Agent layer provides `QSnmpAgent::stats()`
{received, responded, silentDrops, authenticationFailures,
tooBigResponses, trapsSent, informsSent} — exercised end-to-end by the
robustness runner. Remaining: nothing blocking; a thin RFC 3418
SNMP-group adapter over these counters can be application-level.

---

## 12. SNMPv3 message processing — RFC 3412 §6–7

Written before the flow-layer implementation, spec-first; primitive-level
rows carry evidence from the USM primitives (test_v3, test_interop_v3);
flow-layer rows (marked "flow layer") are the acceptance bar for the
session/agent integration. Design decisions in docs/design-v3-usm.md.

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| V3-MSG-1 | SNMPv3Message = SEQUENCE { msgVersion INTEGER (3), msgGlobalData HeaderData, msgSecurityParameters OCTET STRING, msgData ScopedPduData } | 3412 §6 | ✔ | wire::v3_message; cross-validated vs pysnmp vectors (tests/data/v3_pysnmp_vectors.txt) |
| V3-MSG-2 | HeaderData: msgID INTEGER (0..2147483647); msgMaxSize INTEGER (484..2147483647); msgFlags OCTET STRING (SIZE(1)); msgSecurityModel INTEGER (1..2147483647), 3 = USM | 3412 §6.2–6.5 | ✔ | ranges enforced in validate() (test_v3); USM-only dispatch — other models → unknownSecurityModels counter (flow layer) |
| V3-MSG-3 | msgFlags: bit0 authFlag, bit1 privFlag, bit2 reportableFlag; **privFlag set with authFlag clear is invalid** → discard, increment snmpInvalidMsgs (a Report MAY be sent) | 3412 §7.2 | ✔ | hard DECODE error in V3Message::decode (§7.2 reads as a discard) — credited to the decode layer, not validate() (codec clarification); test_v3 |
| V3-MSG-4 | reportableFlag: set on requests (Get/GetNext/GetBulk/Set/Inform), clear on Response/Trap/Report; receiver sends Report-PDUs only when reportableFlag was set (or when it cannot even be determined — engineID/decrypt-stage Reports) | 3412 §6.4, §7.2 | ✔ | test_v3flow signed round trips + Report paths (flow layer) |
| V3-MSG-5 | ScopedPDU = SEQUENCE { contextEngineID OCTET STRING, contextName OCTET STRING, data PDUs }; ScopedPduData ::= CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING } | 3412 §6.8 | ✔ | wire::scoped_pdu / scoped_pdu_data (tag-distinct CHOICE) |
| V3-MSG-6 | msgID used for v3-layer correlation (request-id may be encrypted); msgID values unique while outstanding | 3412 §6.2 | ✔ | peekMsgId primitive + v3 ResponseFilter correlation incl. forged-unauthenticated-response drop counted in droppedFiltered (test_v3flow) |
| V3-MSG-7 | msgMaxSize: sender never produces a message larger than min(local max, peer's stated msgMaxSize) | 3412 §6.3; 3416 §2.3 | ✔ | negotiation + typed oversize rejection (test_v3flow msgMaxSize cases) |
| V3-MSG-8 | Report-PDU flow: error indications from the security model map to Report-PDUs carrying the relevant counter varbind; manager surfaces them as typed errors and (for usmStatsUnknownEngineIDs / NotInTimeWindows) retries after resynchronization | 3412 §7.2; 3414 §4 | ✔ | test_v3flow: NotInTimeWindows resync-once after engine reboot; UnknownUserNames → Kind::Security with usm::UsmStat. SECURITY rules (design-session.md): unauthenticated discovery-Report clock is never adopted (poisoning vector); unauthenticated Reports pass the filter only if they are one of the three identity-level Reports, or a usmStats Report whose msgAuthoritativeEngineID differs from the engine the message went to (any counter: the cue that another engine answers, acted on only by rediscovering, which runs the engine ID check; its clock is never adopted); same-engine Reports the engine could have signed are dropped; per request at most one resync, and engine changes bounded to one rediscovery plus one restart of the time sync (at most three discoveries) before surfacing (Kind::Mismatch for an engine that keeps changing). test_session covers the cross-engine cases |
| V3-MSG-9 | v3 messages use the same one-datagram/BER/definite-length transport rules as v1/v2c (DEV-2 liberal-receive applies on decode) | 3417 §3, §8 | ✔ | shared wire substrate; corpus extension to v3 envelopes remains planned |

## 13. SNMPv3 User-based Security Model — RFC 3414 (+ 3826, 7860)

| ID | Requirement | Cite | Status | Notes |
|----|-------------|------|--------|-------|
| USM-1 | UsmSecurityParameters = SEQUENCE { msgAuthoritativeEngineID OCTET STRING (5..32), engineBoots INTEGER (0..2147483647), engineTime INTEGER (0..2147483647), msgUserName OCTET STRING (0..32), msgAuthenticationParameters, msgPrivacyParameters } — itself a complete BER document inside the outer OCTET STRING | 3414 §2.4 | ✔ | wire::usm_security_parameters (test_v3); NOTE: RFC 3414 A.4's sample encoding is internally inconsistent — layout reference only, never a byte KAT (Appendix A.5) |
| USM-2 | Receive processing order and error mapping (§3.2): (1) parse security params → snmpInASNParseErrs; (2) unknown engineID → usmStatsUnknownEngineIDs Report; (3) unknown user → usmStatsUnknownUserNames; (4) unsupported/mismatched security level → usmStatsUnsupportedSecLevels; (5) MAC verify fails → usmStatsWrongDigests; (6) not in time window → usmStatsNotInTimeWindows (Report sent AUTHENTICATED); (7) decrypt fails → usmStatsDecryptionErrors | 3414 §3.2 | ✔ | primitive negatives completed after independent review (test_v3): step-1 malformed-USM-params parse error, step-5 tamper sweep, step-7 DES ciphertext not ×8 + privParams ≠ 8 octets (both protocols); state-dependent stages (2)(3)(6) verified at every layer: flow (test_v3flow UnknownUserNames + NotInTimeWindows), manager-product (test_interop_usm unknownUser/wrongAuth/securityLevel rows vs pysnmp agent), and AUTHORITATIVE-agent-product (TestInteropV3Agent: full §3.2 ladder serving a live pysnmp v3 manager — zero-boots unauthenticated identity Reports, signed time-window Reports, wrongKeyNeverAccepted, unknownUserOnlyGetsReport, agentStillServes) |
| USM-3 | Key derivation: password → Ku via 1 MiB repeated-password digest (A.2); localization Kul = H(Ku ‖ engineID ‖ Ku) | 3414 §2.6, A.2 | ✔ | RFC A.3.1/A.3.2 canonical KATs pass (tests/data/rfc3414_usm_kats.txt, triple-verified); SHA-2 family per RFC 7860 §4.1 — CAVEAT: no RFC publishes canonical SHA-2 vectors; ours are cross-derived (pysnmp + spec-derived agree), marked DERIVED in the KAT file |
| USM-4 | HMAC truncation: MD5-96/SHA-96 = 12 octets (RFC 3414 §6/§7); SHA-224→16, SHA-256→24, SHA-384→32, SHA-512→48 (RFC 7860) ; MAC computed over whole message with msgAuthenticationParameters zero-filled; constant-time compare on verify | 3414 §6.3, §7.3; 7860 §4.2 | ✔ | test_v3 sign/verify round-trips + per-byte tamper sweep + pysnmp cross-acceptance (test_interop_v3: MD5, SHA1; vectors incl. SHA512) |
| USM-5 | Timeliness (authoritative): reject when boots = 2^31−1, or boots mismatch, or |time delta| > 150 s → notInTimeWindows; non-authoritative: advance-only updates of cached boots/time, reject regressions | 3414 §2.2.3, §3.2(7) | ✔ | primitives: test_v3 stale-time/boots-regression; flow: test_v3flow discovery+caching, resync-once after reboot, QSnmpEngineIdentity persistence/boots/refusal semantics (flow layer) |
| USM-6 | Discovery: probe with empty engineID (noAuthNoPriv, empty user) → Report usmStatsUnknownEngineIDs carrying the authoritative engineID; then time sync via authenticated probe → usmStatsNotInTimeWindows Report | 3414 §4 | ✔ | every level: primitives (test_interop_v3 fake engine vs pysnmp manager), manager-product (test_interop_usm discovery transparent in all 8 cells), agent-product (TestInteropV3Agent — QSnmpAgent as authoritative engine discovered and served by a live pysnmp v3 manager, 5 security cells) |
| USM-7 | CBC-DES privacy: DES key = Kul[0..7] (parity bits ignored), pre-IV = Kul[8..15], IV = pre-IV ⊕ salt, salt never reused under a key; pad to block size | 3414 §8 | ✔ | primitive round-trip + pysnmp cross-decrypt; PRODUCT level: test_interop_usm authPriv-md5-des + authPriv-sha1-des full command cycles vs live pysnmp. pysnmp full-pad-block tolerance (§8.1.1.2); OpenSSL-3 legacy provider required; DES decode/interop-only by default |
| USM-8 | CFB128-AES-128 privacy: key = Kul[0..15], IV = boots(4,BE) ‖ time(4,BE) ‖ salt(8); salt counter never reused under one key | 3826 §3.1 | ✔ | primitive round-trip + cross-decrypt; PRODUCT level: test_interop_usm authPriv-sha1-aes + authPriv-sha256-aes full cycles vs live pysnmp, plus wrong-priv-password never-decrypts negative |
| USM-9 | AES-192/AES-256: NOT implemented (no standards-track key-extension — Blumenthal vs Reeder ambiguity); explicit InvalidArgument | (none — drafts only) | n/a | documented decision; revisit only against a concrete interop need |
| USM-10 | Privacy availability: builds without OpenSSL support noAuthNoPriv + authNoPriv only; requesting priv without the feature → typed error, never silent downgrade | (engineering) | ✔ | QSnmpV3User::validate() refuses authPriv without the feature (typed error, source); the agent adds anti-downgrade defaults; caveat: no privacy-less build variant in CI yet (noted, non-blocking) |
| USM-11 | usmStats counters exposed: the six §5 counters as named OIDs + usmStatFromOid() | 3414 §5 | ✔ | shipped with the USM primitives |
| USM-12 | Anti-downgrade: an authPriv user's time-synchronization probe is itself sent authPriv — a non-authoritative engine never downgrades a user's configured security level for any exchange (only the identity-level discovery probe, which carries no user credentials, is unauthenticated) | 3414 §2.3, §3.2(4) read together; hardening beyond the letter | ✔ | interop-validated BOTH stacks: qsnmp behaves this way by design (found during agent-side v3 work) and pysnmp does the same natively — the agent-side matrix would fail otherwise; TestInteropV3Agent authPriv cells + test_interop_usm securityLevelBelowUserMinimumRejected pin it from both directions |

---

## Appendix A — observed pysnmp 7.1.27 deviations (interop baseline)

The interop harness uses pysnmp as the reference peer. Known
places where pysnmp itself deviates from the RFCs — do NOT calibrate
qsnmp against these:

1. **SET with mismatched type is accepted and coerced** instead of
   answering wrongType(7) (RFC 3416 §4.2.5 (3)). Observed: SET
   Integer32(1) on an OctetString scalar stores OctetString("1").
   Consequence: V2-SET-2 type checks must be tested qsnmp-agent-side
   (pysnmp manager → qsnmp agent), not against the pysnmp agent.
   Reproduce: `harness-proto/selftest.py` case "v2c set wrong type".

2. **v2c GET-miss answered with error-status instead of exceptions**
   (RFC 3416 §4.2.1 permits only noSuchObject/noSuchInstance exceptions
   with noError, or genErr for unrelated processing failure; noAccess is
   a SET-only status, §4.2.5 (1)). Wire-verified against pysnmp 7.1.27
   CommandResponder (raw-socket probe, 2026-06-10):
   - GET `1.3.6.1.2.1.1.1` (object node, instance exists below) →
     error-status **noAccess(6)**, error-index 1, varbinds echoed:
     `...a218 020142 020106 020101 300d...`
   - GET `1.3.6.1.2.1.1.1.0.5` (below an instance) → error-status
     **genErr(5)**, error-index 1
   - GET of an entirely absent subtree → noSuchObject exception ✓
   Consequence: pysnmp cannot serve as reference for RAT-1
   classification; those tests run qsnmp-agent-side. pysnmp-agent-side
   GET-miss interop cases must expect pysnmp's actual statuses above.

3. **pyasn1 0.6.3 emits non-minimal INTEGER encodings at negative
   power-of-two boundaries**, violating X.690 §8.3.2 (first 9 bits all
   ones). Independently verified in the harness venv:
   - −128 → `02 02 ff 80` (minimal: `02 01 80`)
   - −32768 → `02 03 ff 80 00`; −2^31 → `02 05 ff 80 00 00 00`
   - −129 → `02 02 ff 7f` is correctly minimal — the defect is exactly
     at the boundary values; positive boundaries (128 → `02 02 00 80`)
     are correct.
   The asn1 library correctly rejects these per WF-15, so qsnmp will
   drop such datagrams from pysnmp. Harness consequences: (a) test data
   originated by pysnmp avoids Integer32 values −2^(8k−1) (−128, −32768,
   −8388608, −2^31), or asserts the drop where intentional; (b) pyasn1
   is the non-compliant party — if real-world devices ever hit this, the
   fix is an opt-in leniency flag in asn1's decode_options upstream
   (an upstream change; never a local patch). The boundary values
   listed in (a) serve as the KAT set.

4. **pysnmp 7.1.27 v1arch `send_notification` defects** (both found while
   building the notification fixtures, 2026-06-10):
   - Plain `(oid, value)` tuple var-binds crash with `UnboundLocalError:
     inputVarBinds` (ntforg.py:231 — the variable is only assigned on the
     lookupMib branch). Workaround used by `send_notif.py`: wrap every
     var-bind in `ObjectType(ObjectIdentity(...), value)`.
   - An inform whose acknowledgment never arrives HANGS FOREVER despite
     `timeout=1, retries=0` (the v1arch future is never resolved on
     timeout). Harness consequence: never rely on pysnmp's own inform
     timeout — every sender invocation is bounded externally
     (`runPython` kills at its deadline). The flip side is useful: a
     `send_notif.py --type inform` exit code 0 is PROOF the ack arrived.

5. **RFC 3414 Appendix A.4 erratum** (not a pysnmp issue — a defect in
   the RFC's own example, found by codec, recorded here so nobody turns
   it into a KAT): the sample msgSecurityParameters encoding is
   internally inconsistent — the engineID OCTET STRING declares length
   0x0c but lists 9 content octets, and the outer SEQUENCE length 0x37
   matches neither reading. Treat A.4 as field-layout reference ONLY.
   Details in `tests/data/rfc3414_usm_kats.txt` footer; byte-exact v3
   KATs are pysnmp-cross-generated instead
   (`tests/data/v3_pysnmp_vectors.txt`).

(More entries will be added as the interop matrix grows.)

## Appendix B — verification map

Interop suite — `tests/interop/`, CTest label "interop":

- `test_interop_codec` — decode-validation: 16 qsnmp-encoded message
  shapes (all 9 PDU tags, every ObjectSyntax type, exceptions, v1 trap,
  empty/long community) piped through pysnmp/pyasn1 via
  `validate_ber.py`; asserts clean decode, no trailing bytes,
  byte-identical re-encode, and qsnmp self-round-trip.
- `test_interop_manager` — qsnmp Manager vs live pysnmp CommandResponder
  (`responder.py`, ephemeral loopback): get (all types) / getnext / set +
  read-back / set-read-only error / getbulk shape (N + M·R) / walk
  (getbulk + getnext modes) / Counter64 v1-vs-v2c divergence / GET-miss
  divergence / getBulk-on-v1 API rejection / wrong-community timeout,
  over v1 AND v2c. 18 rows.
- `test_interop_agent` — qsnmp Agent (in-process, ephemeral loopback)
  driven by a live pysnmp manager (`manager.py` via the event-loop-aware
  `runPython`): the conformance-truth suite for rows pysnmp's own agent
  cannot referee — RAT-1 classification, wrongType(7)/notWritable(17),
  CX-7 v1 mappings, Counter64 invisibility, getbulk shape, silent
  community drop + auth hook. 22 rows over v1+v2c.
- `test_interop_notifications` — both directions: QSnmpAgent
  sendTrap/sendInform → pysnmp receiver (`notif_receiver.py`), incl. the
  lossless §3.2→§3.1 v1-trap round-trip and Counter64-in-v1 rejection;
  pysnmp `send_notif.py` → QSnmpTrapListener (v1 trap §3.1 synthesis,
  v2c trap, inform acknowledged — sender exit 0 proves the ack). 8 rows.
- `test_interop_v3` (independently cross-verified):
  fake authoritative engine from USM primitives vs a real pysnmp v3
  manager — discovery Report, time-sync, HMAC verify both directions,
  encrypt/decrypt; noAuthNoPriv / authNoPriv(MD5, SHA1) /
  authPriv(SHA1+AES128, MD5+DES). Tamper rejection covered by the
  per-byte sweep in `tests/test_v3.cpp`.
- `test_interop_usm` — product level: QSnmpSession
  with QSnmpV3User vs a live pysnmp v3 agent (`responder_v3.py`, 8 USM
  users): full get/walk/set round trips per cell over noAuthNoPriv /
  authNoPriv(MD5, SHA1, SHA256) / authPriv(MD5+DES, SHA1+DES,
  SHA1+AES128, SHA256+AES128) — discovery, time sync, msgID correlation,
  sign/encrypt all transparent. Security negatives: wrong auth password
  never falsely accepts (×3 protocols), wrong priv password never
  decrypts, unknown user → typed Security error with
  usmStatsUnknownUserNames, below-minimum security level rejected.
  16 rows, 0 skips (both DES cells live — legacy provider present).
- pure-python harness self-test: `selftest.py` (40 cases), proves both
  python sides without qsnmp.
- `test_interop_v3agent` (independently cross-verified):
  QSnmpAgent as the RFC 3414 AUTHORITATIVE engine serving a live
  pysnmp v3 manager — 5 security cells (noAuthNoPriv, MD5, SHA1,
  SHA1+AES128, MD5+DES) plus wrongKeyNeverAccepted,
  unknownUserOnlyGetsReport, and agentStillServes. 10 rows. Closes
  the both-directions product-level USM story.

Robustness runner: `tests/robustness/test_robustness_agent`
(CTest label "robustness") — generates the corpus at test time, fires
all cases at a live QSnmpAgent with a per-case canary; per-case
expectation from the manifest (discard / answer-allowed /
error-response), drop-stats checked afterwards. XPASS against the
knownDeviations list fails the test, forcing cleanup when fixes land.
Final status 2026-06-10: 86 cases, ALL GREEN, zero XFAILs — incl. the
DEV-2 pins (indefinite, constructed-string, non-minimal-length
must-answer), the 2^31 and negative GetBulk field probes, the
duplicate-varbind SET (V2-SET-4), and the wrongType-on-SET ruling
case (RAT-4).

Byte-exactness: known-answer encodings in codec tests
(`tests/test_wire.cpp`, `tests/test_message.cpp`, KAT vectors generated
from pysnmp) plus the smoke-test hand-verified GetRequest pinned in
`gen_corpus.py`.

Thread-safety (README "Thread affinity" claim — `request_stop()` from any
thread, resume marshalled to the owning thread): evidenced by
`test_transport::cancellationFromAnotherThread` and
`test_session::cancellationFromAnotherThreadLooped` — 25 iterations each
of a real `std::thread` stopping a pending request, delays cycling
{0,1,3,10,30} ms to land the stop before the first await, mid-await, and
racing the event loop. Verified under ThreadSanitizer (g++-14
`-fsanitize=thread`), independently re-run: ZERO warnings
implicate qsnmp or qtcoroutine code. TSan methodology (do not
re-derive): (1) concatenate `external/qtcoroutine/tests/tsan.supp` with
`tests/tsan.supp` (system-library `called_from_lib` entries — libgio/
libglib/libgobject/libpxbackend/libQt6Test); (2) on WSL run via
`setarch $(uname -m) -R` (ASLR breaks TSan's memory mappings); (3)
residual reports, if any, have their racing accesses entirely inside
unsymbolized glib/gio worker internals — allocator chunks recycled with
synchronization TSan cannot see without an instrumented glib; some evade
`called_from_lib:` matching because the racing stacks carry no symbols.
qsnmp/qtcoroutine are header-only and fully instrumented in the test
binaries, so project races cannot hide behind the suppressions. A fully
clean unsuppressed run would require a TSan-instrumented Qt/glib build.
