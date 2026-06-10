# qsnmp SNMPv3 + USM — design and implementation notes (task #6)

Status: IMPLEMENTED — wire_v3.hpp, v3message.hpp, usm.hpp, test_v3.cpp
(20 cases). The usm.hpp signatures are STABLE as of task #6 completion
(consumed by #12 flow layer and #13 interop evidence). Cross-validation
against pysnmp 7.1 holds in BOTH directions at primitive level:
qsnmp verifies+decrypts pysnmp-produced messages (committed vectors in
tests/data/v3_pysnmp_vectors.txt: authNoPriv SHA1, authPriv SHA1+AES /
MD5+DES / SHA512+AES), and pysnmp's auth/priv services accept and decrypt
qsnmp-produced messages (tamper rejected). Interop nuance worth keeping:
pysnmp ALWAYS pads CBC-DES (a full block even when aligned) — legal under
RFC 3414 §8.1.1.2; decryptInMessage tolerates a 1..8 octet pad.
Owner: codec. References: RFC 3412 (message processing), RFC 3414 (USM),
RFC 3826 (AES-128 priv), RFC 7860 (HMAC-SHA-2 auth).

## Wire structs (extend `qsnmp::wire`, same aggregate technique as v1/v2c)

```cpp
namespace qsnmp::wire {

// RFC 3412 §6 SNMPv3Message / HeaderData. msg_flags is OCTET STRING(1):
// bit0 authFlag, bit1 privFlag, bit2 reportableFlag.
struct header_data {
    std::int32_t msg_id{};             // 0..2147483647, correlation at the v3 layer
    std::int32_t msg_max_size{};       // 484..2147483647
    asn1::bytes msg_flags;             // exactly 1 octet (validate())
    std::int32_t msg_security_model{}; // 3 = USM
};

// RFC 3412 §6.8 ScopedPDU — reuses the existing v1/v2c `pdus` CHOICE.
struct scoped_pdu {
    asn1::bytes context_engine_id;
    asn1::bytes context_name;
    pdus data;
};

// ScopedPduData ::= CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING }
// SEQUENCE (tag 16) vs OCTET STRING (tag 4): distinct tags, so the asn1
// library's compile-time CHOICE check is satisfied.
using scoped_pdu_data = std::variant<scoped_pdu, asn1::bytes>;

struct v3_message {
    std::int32_t msg_version{};        // 3
    header_data msg_global_data;
    asn1::bytes msg_security_parameters; // opaque OCTET STRING; USM content below
    scoped_pdu_data msg_data;
};

// RFC 3414 §2.4 UsmSecurityParameters — a complete BER document nested
// INSIDE msg_security_parameters (encode/decode as its own unit; this is
// why wire::decode/encode stay generic over the top-level type).
struct usm_security_parameters {
    asn1::bytes msg_authoritative_engine_id;       // 5..32 octets
    std::int32_t msg_authoritative_engine_boots{}; // 0..2147483647
    std::int32_t msg_authoritative_engine_time{};  // 0..2147483647
    asn1::bytes msg_user_name;                     // 0..32 octets
    asn1::bytes msg_authentication_parameters;     // truncated MAC, zeroed during MAC computation
    asn1::bytes msg_privacy_parameters;            // salt (8 octets DES/AES)
};

} // namespace qsnmp::wire
```

Public layer additions: `Version::V3 = 3` and the separate `qsnmp::V3Message`
with `scopedPdu()` accessors (community-based `Message` and v3 share no header
fields). v3 transport correlation uses the delivered `peekMsgId` — see
Resolved decision 4.

## Crypto plan

### Authentication (Qt only, no new deps)
- Key derivation: RFC 3414 A.2 password_to_key (1 MiB repeated-password
  digest) + localization Kul = H(Ku || engineID || Ku). `QCryptographicHash`
  (Md5, Sha1, Sha224/256/384/512) — incremental `addData` in chunks, never
  materialize the 1 MiB stream.
- MAC: HMAC via `QMessageAuthenticationCode`, truncated per algorithm:
  HMAC-MD5-96 / HMAC-SHA-96 (12 octets, RFC 3414 §6/§7); RFC 7860
  HMAC-128-SHA-224 (16), HMAC-192-SHA-256 (24), HMAC-256-SHA-384 (32),
  HMAC-384-SHA-512 (48). MAC is computed over the whole encoded message with
  msgAuthenticationParameters zero-filled; we encode with a zeroed
  placeholder of the right truncated length, MAC, then re-encode with the
  real MAC (lengths identical by construction — no offset surgery).
- Verification is constant-time compare on the truncated MAC; timeliness
  window ±150 s, boots/time rules per RFC 3414 §3.2; usmStats counters +
  Report-PDU generation (Report decode already works — tag 8 shipped in v1/v2c).
- Discovery (empty engineID probe → REPORT with usmStatsUnknownEngineIDs)
  is a protocol exchange: codec provides the message primitives; the
  session/agent layers drive the exchange.

### Privacy (OpenSSL EVP behind a CMake option)
- `QSNMP_WITH_PRIVACY` (default: auto-detect OpenSSL, OFF if absent);
  without it qsnmp supports noAuthNoPriv + authNoPriv only.
- CBC-DES (RFC 3414 §8): DES key = Kul[0..7], pre-IV = Kul[8..15],
  IV = pre-IV XOR salt. NOTE: in OpenSSL 3.x single-DES ("DES-CBC") lives in
  the *legacy* provider — we must `OSSL_PROVIDER_load(NULL, "legacy")` or
  document DES as unavailable on hardened systems. DES stays
  decode/interop-only-by-default; we never pick it for new credentials.
- CFB128-AES-128 (RFC 3826): key = Kul[0..15],
  IV = engineBoots(4,BE) || engineTime(4,BE) || salt(8). Default provider, no
  legacy issues. AES-192/256 (Blumenthal vs Reeder key-extension ambiguity)
  explicitly OUT of scope for v1 — documented, not implemented.
- Salt: 64-bit counter, never reused under one key (RFC 3414 §8.1.1.1 /
  RFC 3826 §3.1.2.1). OWNERSHIP (seam decision with manager): the flow
  layer's UsmContext owns and persists the counter; usm::encryptScopedPdu /
  encryptInMessage take it BY REFERENCE, consume the current value and
  increment exactly once on success — the codec never stores it, the flow
  layer never constructs IVs. Same shape on the agent's authoritative side.

## Test plan
- Key-localization KATs: tests/data/rfc3414_usm_kats.txt — RFC A.3/A.5
  canonical values (verified against rfc-editor.org text AND reproduced by
  hashlib-from-spec AND pysnmp 7.1) plus cross-derived SHA-2 family vectors.
- RFC 3414 A.4 msgSecurityParameters sample has internally inconsistent
  lengths (see note in the KAT file) — field-layout reference only. Byte-exact
  v3 message KATs will be cross-generated with pysnmp, both directions, same
  evidence standard as v1/v2c.
- Auth failure matrix: wrong key, truncated/over-long MAC, bit-flipped
  message, stale time, boots regression, flag/security-level mismatches
  (§3.2 step ordering), malformed USM parameters inside valid outer message.
- Priv round-trips + cross-decrypt with pysnmp; DES only when the legacy
  provider loads.

## Resolved decisions (team-lead ruling + #6↔#12 co-design with manager)
1. **Separate `qsnmp::V3Message`** — the v3 envelope shares nothing structural
   with the v1/v2c wrapper except the PDU CHOICE (reused inside ScopedPDU);
   transport/session dispatch on the version octet.
2. **Codec stays pure; USM state lives in the flow layer** — codec exposes
   functions of (bytes, keys, context-snapshot) → expected<...> with no
   stored state and no I/O (testable against the KAT file alone). Manager's
   `QSnmpSession` holds the non-authoritative per-target context (engineID
   cache, boots/time sync, localized-key cache); the Agent holds the
   authoritative one. Joint UsmContext sketch happens in #12.
3. **Split primitives, not a one-shot decode** (team-lead concurs): envelope
   encode/decode (no crypto) / sign / verify / encryptScopedPdu /
   decryptScopedPdu as separate pure functions — RFC 3414 §3.2 is inherently
   staged (parse envelope → look up user by engineID+name → verify → decrypt
   → parse ScopedPDU) and each stage's failure maps to a different usmStats
   Report; a one-shot would need a user-lookup callback baked into the codec.
   A thin convenience wrapper may come later if it earns its keep. Digest
   placement, IV construction and salt management stay INSIDE sign/encrypt —
   callers never touch offsets or IVs (manager requirement).
4. **`peekMsgId` — DELIVERED** (qsnmp/message.hpp, alongside peekRequestId
   and peekCommunity): shallow walk to msgGlobalData.msgID, version-3 gated,
   same zero-alloc/never-throws contract. msgID is the correct v3 correlation
   key — always plaintext, while the request-id inside ScopedPduData may be
   encrypted. Hand-built discovery-probe vector validated against pysnmp's
   SNMPv3Message schema decode.
5. **usmStats constants** (to ship with #6): the six RFC 3414 §5 counters
   (usmStatsUnsupportedSecLevels 1.3.6.1.6.3.15.1.1.1 … usmStatsDecryptionErrors
   …1.6) as named Oid constants plus a `usmStatFromOid()` lookup so the flow
   layer's Report-PDU mapping has no magic numbers.
6. **msgMaxSize** is carried verbatim by the codec (range-checked 484..2^31-1
   in validate()); negotiation `min(ours, theirs)` is flow-layer policy.
