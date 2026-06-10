#!/usr/bin/env python3
"""Deterministic malformed-datagram corpus generator (task #8, RB-* rows of
docs/compliance.md).

Emits raw UDP payloads into an output directory plus a manifest.json that
maps each file to its compliance-checklist ID and the required behavior.
The corpus is generated (not committed) so the repo stays binary-free:
the future CTest runner invokes this script, then feeds every file to the
qsnmp decoder / a live qsnmp Agent socket and asserts:

  - no crash, no hang, bounded memory (blanket rule, §10 of compliance.md)
  - expect "discard": no response datagram is sent (agent), or the decode
    surfaces an error (decoder API) — never a Response-PDU
  - expect "decode-error": the wire-level decode must fail cleanly

Only python3 stdlib; zero randomness — byte-identical output on every run.

Usage: gen_corpus.py OUTDIR
"""

import json
import sys
from pathlib import Path

# --- minimal BER helpers (definite length) ---


def ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + ber_len(len(content)) + content


def ber_int(value: int, tag: int = 0x02) -> bytes:
    if value == 0:
        return tlv(tag, b"\x00")
    length = (max(value, ~value).bit_length() // 8) + 1
    return tlv(tag, value.to_bytes(length, "big", signed=True))


def ber_uint(value: int, tag: int) -> bytes:  # for application types
    body = value.to_bytes((value.bit_length() + 7) // 8 or 1, "big")
    if body[0] & 0x80:
        body = b"\x00" + body
    return tlv(tag, body)


def ber_oid(subids) -> bytes:
    first, second, *rest = subids
    body = bytearray([40 * first + second])
    for s in rest:
        chunk = bytearray([s & 0x7F])
        s >>= 7
        while s:
            chunk.append(0x80 | (s & 0x7F))
            s >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def varbind(oid_bytes: bytes, value: bytes) -> bytes:
    return tlv(0x30, oid_bytes + value)


def pdu(tag: int, request_id: int, varbinds: bytes,
        error_status: int = 0, error_index: int = 0) -> bytes:
    return tlv(tag, ber_int(request_id) + ber_int(error_status) +
               ber_int(error_index) + tlv(0x30, varbinds))


def message(version: int, community: bytes, pdu_bytes: bytes) -> bytes:
    return tlv(0x30, ber_int(version) + tlv(0x04, community) + pdu_bytes)


SYSDESCR = ber_oid([1, 3, 6, 1, 2, 1, 1, 1, 0])
NULL = b"\x05\x00"

# Known-good v2c GetRequest (byte-identical to smoke/snmp_smoke.cpp's
# hand-verified known answer).
GOOD = message(1, b"public", pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL)))
GOOD_V1 = message(0, b"public", pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL)))

assert GOOD.hex() == (
    "302702010104067075626c6963a01a02021234020100020100300e300c06082b06"
    "010201010100" "0500"), GOOD.hex()

cases = []  # (filename, rb_id, description, expect, payload)


def add(name, rb, desc, payload, expect="discard"):
    cases.append((name, rb, desc, expect, payload))


# RB-1: undecodable messages -------------------------------------------------
for i in range(1, len(GOOD)):
    add(f"rb1_truncated_{i:02d}", "RB-1",
        f"valid GetRequest truncated to {i} bytes", GOOD[:i])
add("rb1_garbage", "RB-1", "64 bytes of 0xff", b"\xff" * 64)
add("rb1_bad_top_tag", "RB-1", "top-level tag 0x31 instead of SEQUENCE 0x30",
    b"\x31" + GOOD[1:])
add("rb1_outer_len_overrun", "RB-1",
    "outer length claims 4 bytes more than datagram carries",
    bytes([GOOD[0], GOOD[1] + 4]) + GOOD[2:])
add("rb1_inner_len_overrun", "RB-1",
    "PDU length larger than remaining message content",
    GOOD[:14] + bytes([0x7F]) + GOOD[15:])
add("rb1_version_wrong_tag", "RB-1", "version encoded as OCTET STRING",
    tlv(0x30, tlv(0x04, b"\x01") + tlv(0x04, b"public") +
        pdu(0xA0, 1, varbind(SYSDESCR, NULL))))
add("rb1_community_wrong_tag", "RB-1", "community encoded as INTEGER",
    tlv(0x30, ber_int(1) + ber_int(0x70) +
        pdu(0xA0, 1, varbind(SYSDESCR, NULL))))

# RB-2: unknown version ------------------------------------------------------
for v, label in [(2, "2"), (3, "3"), (99, "99"), (-1, "negative"),
                 (2**40, "huge-multibyte")]:
    add(f"rb2_version_{label}", "RB-2", f"version {v}",
        message(v, b"public", pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL))))

# RB-3: well-formed message, unknown community (agent: silent drop, no
# error response; optionally authenticationFailure trap elsewhere)
add("rb3_unknown_community", "RB-3", "valid GetRequest, community 'wr0ng'",
    message(1, b"wr0ng", pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL))))
add("rb3_empty_community", "RB-3", "valid GetRequest, empty community",
    message(1, b"", pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL))))

# RB-4: wrapper OK, PDU layer broken ----------------------------------------
add("rb4_unknown_pdu_tag", "RB-4", "PDU tag 0xAF (undefined context tag)",
    message(1, b"public", pdu(0xAF, 1, varbind(SYSDESCR, NULL))))
add("rb4_pdu_is_primitive", "RB-4", "data field is an INTEGER, not a PDU",
    message(1, b"public", ber_int(42)))
add("rb4_missing_error_fields", "RB-4",
    "PDU with request-id then directly the varbind list",
    message(1, b"public",
            tlv(0xA0, ber_int(1) + tlv(0x30, varbind(SYSDESCR, NULL)))))
add("rb4_varbind_not_sequence", "RB-4", "varbind list holds an OID directly",
    message(1, b"public",
            tlv(0xA0, ber_int(1) + ber_int(0) + ber_int(0) +
                tlv(0x30, SYSDESCR))))

# RB-5: resource-exhaustion shapes -------------------------------------------
add("rb5_len_4gb", "RB-5", "outer length 0x84 FF FF FF FF (4 GiB claim)",
    b"\x30\x84\xff\xff\xff\xff" + GOOD[2:])
add("rb5_nesting_bomb", "RB-5",
    "10000 nested SEQUENCE headers (depth bomb)",
    b"\x30\x82\x4e\x20" * 2 + b"\x30" * 9996)
deep = NULL
for _ in range(2000):
    deep = tlv(0x30, deep)
add("rb5_nesting_wellformed", "RB-5",
    "2000-deep well-formed nested SEQUENCEs as message data", deep)
# Team ruling (team-lead, 2026-06-10): RFC 3417 §8's definite-length rule
# constrains ENCODERS; receivers may be liberal. asn1 decodes indefinite
# safely (depth-limited), so answering is CORRECT — expect a normal answer.
add("rb5_indefinite_length", "RB-5",
    "indefinite-length (0x80) top-level SEQUENCE — encoder-side prohibition "
    "only (RFC 3417 §8); liberal receive ruled correct",
    b"\x30\x80" + GOOD[2:] + b"\x00\x00", expect="answer-allowed")
# RFC 3417 §8(1) explicitly PERMITS more-than-minimal length octets in the
# definite-long form — this is a valid SNMP message under every policy
# variant discussed; the agent MUST answer it.
add("rb5_nonminimal_length", "RB-5",
    "outer SEQUENCE length in long form 0x81 0x27 (minimal would be 0x27)",
    b"\x30\x81" + bytes([GOOD[1]]) + GOOD[2:], expect="must-answer")
# RFC 3417 §8(2) companion form: constructed-form OCTET STRING (tag 0x24)
# for the community. Under DEV-2 (liberal receive, FINAL ruling) either a
# drop (decoder rejects constructed primitives) or a normal answer is
# acceptable — the case pins no-crash/no-mis-response, not the choice.
add("rb5_constructed_string", "RB-5",
    "community encoded as constructed-form OCTET STRING (0x24)",
    tlv(0x30, ber_int(1) +
        tlv(0x24, tlv(0x04, b"pub") + tlv(0x04, b"lic")) +
        pdu(0xA0, 0x1234, varbind(SYSDESCR, NULL))),
    expect="answer-allowed")
# DoS guard probe (design-agent.md: GetBulk production is size-capped, not
# repetition-driven): max-repetitions = 2^31-1 must yield one bounded,
# datagram-sized response — never OOM, never hang.
add("rb5_bulk_maxrep_2_31", "RB-5",
    "GetBulk with max-repetitions 2147483647 — bounded response required",
    message(1, b"public",
            tlv(0xA5, ber_int(0x77) + ber_int(0) + ber_int(2**31 - 1) +
                tlv(0x30, varbind(SYSDESCR, NULL)))),
    expect="answer-allowed")

# RB-6: oversized components -------------------------------------------------
add("rb6_oid_200_subids", "RB-6", "OID with 200 sub-identifiers (max 128)",
    message(1, b"public",
            pdu(0xA0, 1, varbind(ber_oid([1, 3] + [6] * 198), NULL))))
add("rb6_oid_subid_over_2_32", "RB-6", "OID sub-identifier 2^33",
    message(1, b"public",
            pdu(0xA0, 1, varbind(ber_oid([1, 3, 2**33]), NULL))))
add("rb6_octets_70000", "RB-6",
    "OCTET STRING value of 70000 octets (ObjectSyntax cap 65535)",
    message(1, b"public",
            pdu(0xA3, 1, varbind(SYSDESCR, tlv(0x04, b"A" * 70000)))))
add("rb6_counter32_overwide", "RB-6",
    "Counter32 with 6-byte content (exceeds 2^32-1)",
    message(1, b"public",
            pdu(0xA0, 1, varbind(SYSDESCR, tlv(0x41, b"\x01" * 6)))))

# V2-BULK-7: negative non-repeaters/max-repetitions are outside INTEGER
# (0..max-bindings); common practice (pysnmp, net-snmp) clamps to 0. Either
# a clamped answer or a drop is robust — pin no-crash/no-mis-response.
add("rb5_bulk_negative_fields", "RB-5",
    "GetBulk with non-repeaters=-1 and max-repetitions=-1",
    message(1, b"public",
            tlv(0xA5, ber_int(0x78) + ber_int(-1) + ber_int(-1) +
                tlv(0x30, varbind(SYSDESCR, NULL)))),
    expect="answer-allowed")
# V2-SET-4: same variable named twice with different values — valid SNMP,
# assignment implementation-specific, must never crash. Targets the
# writable string (registered by the robustness runner).
add("rb12_duplicate_varbind_set", "RB-12",
    "SetRequest naming 1.3.6.1.4.1.99999.1.3.0 twice with different values",
    message(1, b"public",
            tlv(0xA3, ber_int(0x79) + ber_int(0) + ber_int(0) +
                tlv(0x30,
                    varbind(ber_oid([1, 3, 6, 1, 4, 1, 99999, 1, 3, 0]),
                            tlv(0x04, b"first")) +
                    varbind(ber_oid([1, 3, 6, 1, 4, 1, 99999, 1, 3, 0]),
                            tlv(0x04, b"second"))))),
    expect="answer-allowed")

# RB-7: Counter64 in a v1 message (RFC 3584 §4.2.2.1: discard, no response)
add("rb7_counter64_in_v1_set", "RB-7",
    "v1 SetRequest carrying a Counter64 value",
    message(0, b"public",
            pdu(0xA3, 1, varbind(SYSDESCR, ber_uint(2**63, 0x46)))))

# RB-8: PDU type invalid for the message version ------------------------------
add("rb8_getbulk_in_v1", "RB-8", "GetBulk PDU (0xA5) inside version-0 message",
    message(0, b"public", pdu(0xA5, 1, varbind(SYSDESCR, NULL))))
add("rb8_inform_in_v1", "RB-8", "InformRequest (0xA6) inside version-0 message",
    message(0, b"public", pdu(0xA6, 1, varbind(SYSDESCR, NULL))))
add("rb8_v2trap_in_v1", "RB-8", "SNMPv2-Trap (0xA7) inside version-0 message",
    message(0, b"public", pdu(0xA7, 1, varbind(SYSDESCR, NULL))))
add("rb8_report_in_v2c", "RB-8", "Report (0xA8) inside v2c message",
    message(1, b"public", pdu(0xA8, 1, varbind(SYSDESCR, NULL))))
add("rb8_v1trap_in_v2c", "RB-8", "v1 Trap-PDU (0xA4) inside v2c message",
    message(1, b"public",
            tlv(0xA4, ber_oid([1, 3, 6, 1, 4, 1, 99999]) +
                tlv(0x40, b"\x7f\x00\x00\x01") + ber_int(6) + ber_int(1) +
                ber_uint(12345, 0x43) + tlv(0x30, b""))))

# RB-9: unsolicited Response (fed to a manager socket with no matching
# outstanding request-id; test logic supplies the live context)
add("rb9_unsolicited_response", "RB-9",
    "well-formed v2c Response, request-id 0x7654 never issued",
    message(1, b"public",
            pdu(0xA2, 0x7654, varbind(SYSDESCR, tlv(0x04, b"spoof")))))

# RB-12: malformed responses (manager-side decode) ----------------------------
# Team ruling (team-lead, 2026-06-10): Get-class value fields are IGNORED
# per RFC 3416 §4.2.1, so answering is correct. Set-class is different —
# the value matters there, and an exception marker can never be a valid
# assignment type: expect a wrongType(7) error RESPONSE, not a drop.
add("rb12_exception_in_request", "RB-12",
    "noSuchObject exception marker inside a GetRequest",
    message(1, b"public", pdu(0xA0, 1, varbind(SYSDESCR, b"\x80\x00"))),
    expect="answer-allowed")
# Targets the canonical writable string instance (1.3.6.1.4.1.99999.1.3.0,
# registered writable by the robustness runner) so RFC 3416 §4.2.5 reaches
# step (3) wrongType instead of failing earlier at (2) notWritable.
add("rb12_exception_in_set", "RB-12",
    "noSuchObject exception marker as a SetRequest value on a writable object",
    message(1, b"public",
            pdu(0xA3, 1, varbind(ber_oid([1, 3, 6, 1, 4, 1, 99999, 1, 3, 0]),
                                 b"\x80\x00"))),
    expect="error-response")
add("rb12_error_index_negative", "RB-12", "Response with error-index -1",
    message(1, b"public",
            pdu(0xA2, 1, varbind(SYSDESCR, NULL), error_status=5,
                error_index=-1)),
    expect="decode-error-or-discard")

# RB-13: size edges ------------------------------------------------------------
add("rb13_empty", "RB-13", "zero-length datagram", b"")
add("rb13_one_byte", "RB-13", "single 0x30 byte", b"\x30")
add("rb13_64k", "RB-13", "65507-byte datagram of valid-looking prefix + junk",
    GOOD + b"\x00" * (65507 - len(GOOD)))

# RB-14: trailing garbage -----------------------------------------------------
add("rb14_trailing_garbage", "RB-14",
    "well-formed GetRequest followed by 8 junk bytes", GOOD + b"\xde\xad" * 4)
add("rb14_two_messages", "RB-14",
    "two complete back-to-back messages in one datagram", GOOD + GOOD_V1)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    for name, rb, desc, expect, payload in cases:
        (out / f"{name}.bin").write_bytes(payload)
        manifest.append({"file": f"{name}.bin", "id": rb,
                         "description": desc, "expect": expect,
                         "size": len(payload)})
    (out / "manifest.json").write_text(json.dumps(manifest, indent=1))
    print(f"wrote {len(cases)} corpus files to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
