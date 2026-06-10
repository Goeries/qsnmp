#!/usr/bin/env python3
"""Line-protocol BER validator for qsnmp-encoded SNMP messages (task #7
decode-validation: qsnmp encode -> pysnmp/pyasn1 decode -> re-encode).

Protocol (one transaction per line, stdout flushed per reply):

  stdin:  <hex of a complete SNMP message>
  stdout: OK <hex of pyasn1's re-encoding>      decoded cleanly, no trailing
          FAIL <reason>                          decode failed

The C++ side asserts OK and (where pyasn1 encodes canonically) byte
equality of the re-encoding. Version is taken from the message itself;
v1 (0) and v2c (1) both supported.

CAUTION: pyasn1 0.6.3 re-encodes Integer32 values -2^(8k-1) non-minimally
(compliance.md Appendix A.3) — test data avoids those values, so byte
equality remains assertable.
"""

import sys

from pyasn1.codec.ber import decoder, encoder
from pysnmp.proto import api

DECODE_VERSION = getattr(api, "decode_message_version", None) or getattr(
    api, "decodeMessageVersion"
)


def validate(hex_msg: str) -> str:
    try:
        raw = bytes.fromhex(hex_msg)
    except ValueError:
        return "FAIL not-hex"
    try:
        version = int(DECODE_VERSION(raw))
    except Exception as exc:  # noqa: BLE001 - report, never crash
        return f"FAIL version-undecodable: {type(exc).__name__}"
    module = api.PROTOCOL_MODULES.get(version)
    if module is None:
        return f"FAIL unsupported-version: {version}"
    try:
        msg, rest = decoder.decode(raw, asn1Spec=module.Message())
    except Exception as exc:  # noqa: BLE001
        return f"FAIL decode: {type(exc).__name__}: {exc}"
    if rest:
        return f"FAIL trailing-bytes: {len(rest)}"
    try:
        reencoded = encoder.encode(msg)
    except Exception as exc:  # noqa: BLE001
        return f"FAIL reencode: {type(exc).__name__}"
    return f"OK {bytes(reencoded).hex()}"


def main() -> int:
    print("VALIDATOR READY", flush=True)
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        if line == "QUIT":
            break
        print(validate(line), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
