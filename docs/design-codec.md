# qsnmp codec layer — design (task #2)

Status: implemented and ratified (team decisions 1–3 approved by team-lead).
Owner: codec. Scope: pure wire-format/value layer for SNMPv1 + SNMPv2c — no
sockets; transport and sessions live one layer up.

## Two-layer design

### Layer A: `qsnmp::wire` (include/qsnmp/wire.hpp)

snake_case structs that mirror the ASN.1 modules of RFC 1157 / RFC 3416
positionally, so the asn1 library's automatic aggregate↔SEQUENCE mapping does
the codec work. Proven byte-exact against the research smoke test and
pysnmp/pyasn1 vectors.

```cpp
namespace qsnmp::wire {
// RFC 2578 §7.1 application types
using ip_address = asn1::implicit<0, asn1::bytes,    asn1::tag_class::application>; // 4 octets
using counter32  = asn1::implicit<1, std::uint32_t,  asn1::tag_class::application>;
using gauge32    = asn1::implicit<2, std::uint32_t,  asn1::tag_class::application>;
using unsigned32 = gauge32;                              // same tag [APPLICATION 2]
using time_ticks = asn1::implicit<3, std::uint32_t,  asn1::tag_class::application>;
using opaque     = asn1::implicit<4, asn1::bytes,    asn1::tag_class::application>;
using counter64  = asn1::implicit<6, std::uint64_t,  asn1::tag_class::application>;

// RFC 3416 §4.2.1 exceptions (context-class IMPLICIT NULL)
using no_such_object   = asn1::implicit<0, asn1::null_t>;
using no_such_instance = asn1::implicit<1, asn1::null_t>;
using end_of_mib_view  = asn1::implicit<2, asn1::null_t>;

using value = std::variant<asn1::null_t, std::int32_t, asn1::bytes, asn1::oid,
                           ip_address, counter32, gauge32, time_ticks, opaque,
                           counter64, no_such_object, no_such_instance, end_of_mib_view>;

struct var_bind  { asn1::oid name; value v; };
struct pdu       { std::int32_t request_id, error_status, error_index;
                   std::vector<var_bind> bindings; };
struct bulk_pdu  { std::int32_t request_id, non_repeaters, max_repetitions;
                   std::vector<var_bind> bindings; };          // RFC 3416 §4.2.3
struct trap_pdu  { asn1::oid enterprise; ip_address agent_addr;
                   std::int32_t generic_trap, specific_trap; time_ticks time_stamp;
                   std::vector<var_bind> bindings; };          // RFC 1157 §4.1.6

using pdus = std::variant<asn1::implicit<0, pdu>,      // GetRequest
                          asn1::implicit<1, pdu>,      // GetNextRequest
                          asn1::implicit<2, pdu>,      // Response
                          asn1::implicit<3, pdu>,      // SetRequest
                          asn1::implicit<4, trap_pdu>, // Trap-PDU (v1)
                          asn1::implicit<5, bulk_pdu>, // GetBulkRequest
                          asn1::implicit<6, pdu>,      // InformRequest
                          asn1::implicit<7, pdu>,      // SNMPv2-Trap
                          asn1::implicit<8, pdu>>;     // Report

struct message { std::int32_t version; asn1::bytes community; pdus data; };

asn1::result<message> decode(asn1::bytes_view, asn1::decode_options = {});   // ZERO-COPY
asn1::result<std::vector<std::byte>> encode(const message &);
void to_owned(message &);                       // recursive view→owned detach
std::uint32_t pdu_tag(const pdus &);            // 0..8
std::optional<std::int32_t> request_id(const pdus &);   // nullopt for trap_pdu
}
```

Key rules baked into this layer:

- **Never C++ enums in wire structs.** The asn1 library maps enums to
  ENUMERATED (tag 10); SNMP requires INTEGER (tag 2). All integer fields are
  plain `std::int32_t`/`std::uint32_t`/`std::uint64_t`; named constants live
  in the public layer only.
- **INTEGER value alternative is `std::int32_t`** — SMIv2 Integer32
  (RFC 2578 §7.1.1); request-id / error-status / error-index are Integer32
  too (RFC 3416 §3). Counter64 is full-range `uint64`.
- **Zero-copy decode.** `asn1::bytes` fields are views into the datagram
  buffer; callers keep the buffer alive or call `to_owned()`. The public
  layer deep-copies at the boundary.
- **No semantic validation — by design.** `wire::encode` emits whatever you
  build (only X.690-level constraints like OID validity apply). This is qa's
  ratified escape hatch for generating adversarial/non-compliant packets in
  robustness tests (task #8). Compliance enforcement is the public layer's
  job.

### Layer B: `qsnmp` public API (error.hpp, oid.hpp, value.hpp, message.hpp)

Namespaced CamelCase classes with camelCase methods (ratified decision #1; no
Q-prefix), fully owning (no views escape), Qt-bridged.

- **`qsnmp::Error`** — `Kind::Ber` (asn1 errc + absolute byte offset,
  formatted diagnostic) or `Kind::Semantic` (SNMP rule violation); `text()`.
- **`qsnmp::Oid`** — owns `std::vector<quint64>`; `fromString()` (accepts
  ≥1 arc so subtree prefixes like "1.3" parse; X.660 validity is separate via
  `isValid()`), `toString()`, `startsWith()`, `append/appended/parent`,
  `operator<=>` lexicographic by arc — exactly RFC 3416 §4.2.2.1 MIB order,
  so `Oid` works directly as an ordered MIB-map key — plus `qHash`.
- **`qsnmp::Value`** — named factories (`Value::counter32(n)`,
  `Value::octetString(...)`, `Value::ipAddress(QHostAddress)`, ...) because
  several SNMP types share a C++ representation; optional-returning typed
  getters; `toString()` for diagnostics; `type()` / `isException()`.
  QHostAddress is the IpAddress representation (ratified decision #2 — the
  single INTERFACE target already links Qt6::Network). `toJson()` is the
  canonical JSON projection: numbers for the integral types (TimeTicks raw
  centiseconds; Counter64 qint64-exact, decimal string above 2^63−1),
  UTF-8-or-colon-hex OctetString, always-colon-hex Opaque, dotted Oid /
  IpAddress strings, and `std::nullopt` for Null and the v2c exceptions
  (a missing datum, not JSON null).
- **`qsnmp::tc`** (textualconventions.hpp) — SNMPv2-TC decode helpers
  (RFC 2579), pure functions over `Value` returning `std::nullopt` on any
  type/range mismatch: `truthValue` (1/2 → bool, nothing else), `macAddress`
  (exactly 6 octets → colon-hex), `dateAndTime` (8/11 octets →
  range-validated `QDateTime`; 11-octet UTC offset → `Qt::OffsetFromUTC`,
  8-octet zone-unspecified → `Qt::LocalTime`; leap second 60 normalizes to
  the following :00), `colonHex` (forced hex rendering, shared with
  `Value::toJson` via `detail::toColonHex`).
- **`qsnmp::VarBind { Oid oid; Value value; }`**
- **`qsnmp::Pdu`** — one struct for all eight non-trap PDU types
  (`PduType type` discriminates); GetBulk carries `nonRepeaters` /
  `maxRepetitions` as their own fields (the wire codec maps them onto the
  error-status/error-index positions per RFC 3416 §3).
- **`qsnmp::TrapPduV1`** — genuinely different shape (RFC 1157 §4.1.6), so a
  separate struct; `Message.pdu` is `std::variant<Pdu, TrapPduV1>`.
- **`qsnmp::Message`** — `version` / `community` / `pdu`, plus `pduType()`,
  `requestId()` (nullopt for v1 traps), and the codec entry points below.
- **Enums** (public layer only): `Version{V1=0,V2c=1}`, `PduType` (= wire
  tag), `ErrorStatus` (RFC 3416 §3, NoError..InconsistentName), `GenericTrap`
  (RFC 1157, ColdStart..EnterpriseSpecific).

### Semantics policy (ratified decision #3)

- `Message::decode(QByteArrayView)` → `std::expected<Message, Error>`:
  **strict BER** (the asn1 library even enforces INTEGER/OID minimality,
  which X.690 mandates for BER) but **lenient SNMP semantics** — sloppy
  real-world agents send Counter64 inside v1 messages; we decode and let the
  caller decide. Decoding deep-copies: the datagram buffer may be freed as
  soon as decode returns. Two decode-time exceptions that are representational,
  not semantic: an IpAddress/agent-addr whose OCTET STRING is not exactly 4
  octets (QHostAddress cannot hold it; RFC 2578 §7.1.5), and version values
  other than 0/1 (v3 has a different message structure; refused with a clear
  error until task #6).
- `Message::validate()` → `std::optional<Error>`: version/PDU/value
  compatibility — Counter64 and exceptions are v2c-only; exceptions only in
  Response-PDUs; Trap-PDU v1-only; GetBulk/Inform/TrapV2/Report v2c-only;
  error-status ≤5 in v1, ≤18 in v2c; error-index in 0..#varbinds; GetBulk
  fields non-negative; generic-trap 0..6; OIDs X.660-valid; IpAddress values
  IPv4.
- `Message::encode()` → `std::expected<QByteArray, Error>`: **always runs
  validate() first** — qsnmp never emits a non-compliant packet through the
  public API.

### Transport fast path

`qsnmp::peekRequestId(QByteArrayView) noexcept → std::optional<qint32>`
(message.hpp): shallow TLV walk (four bounds-checked header parses, zero
allocation, no full decode) for per-datagram correlation against the
in-flight request table. Returns nullopt for the v1 Trap-PDU, v3-framed
messages, and malformed input — never throws. Tolerates non-minimal INTEGER
request-ids that the strict full decode rejects (correlate first, then let
decode produce the real diagnostic).

## Testing

- `tests/test_wire.cpp` — wire KATs (byte-exact encode AND re-encode of
  pysnmp-generated vectors), every-alternative round-trips with edge values,
  zero-copy/to_owned semantics, full truncation sweep, malformed corpus
  (wrong tags, primitive-vs-constructed, length overflow, non-minimal
  INTEGER, OID arc overflow).
- `tests/test_message.cpp` — Oid parse/order/prefix/hash, Value
  factories/getters/equality, KAT re-checks through the public API, deep-copy
  ownership proof (decode → clobber+free buffer → values intact), validate()
  rejection matrix, lenient-decode demonstration, peekRequestId suite.
- Cross-validation both directions with pysnmp 7.1 / pyasn1 0.6.3
  (generator + verifier scripts kept in /tmp during development; vectors
  inlined in the tests).

## Known interop caveat

pyasn1 0.6.3 emits non-minimal INTEGER encodings at negative
power-of-two boundaries (−128 → `02 02 ff 80`, INT32_MIN → 5 octets).
X.690 §8.3.2 forbids this **even in BER** ("the bits of the first octet and
bit 8 of the second octet shall not all be ones") and the asn1 library
rightly enforces it, so qsnmp rejects such datagrams at decode.
Consequence for the pysnmp interop harness (task #7): avoid boundary-negative
Integer32 values in generated traffic, or expect (correct) rejection. Our
encoder always emits minimal form, which pysnmp accepts.

## SNMPv3 (task #6 preview)

The v3 message (`msgGlobalData`, `msgSecurityParameters` as OCTET STRING
containing BER, ScopedPDU) is a different outer structure reusing this
layer's `pdus` CHOICE inside the ScopedPDU. It will be a sibling wire struct
plus USM security processing — no changes expected to the Layer A/B types
above; `Version::V3 = 3` will be added to the public enum.
