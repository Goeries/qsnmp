#!/usr/bin/env python3
"""pysnmp interop fixture: SNMP v1/v2c command responder on loopback.

Binds an ephemeral UDP port (unless --port given), prints

    READY <host> <port>

on stdout (flushed) once the agent is fully configured, then serves until
--timeout seconds elapse or the process is killed. A CTest fixture parses
the READY line to learn the port, runs the C++ manager tests against it,
then tears the process down.

Serves deterministic test objects under 1.3.6.1.4.1.99999.1 (see TEST_OBJECTS
below) plus pysnmp's stock SNMPv2-MIB system group. Two writable scalars
(.3.0 OctetString, .10.0 Integer32) support SET tests. The Counter64 at .8.0
exists to verify RFC 3584 §4.4 v1 coexistence behavior (skipped on v1
GetNext/walk, noSuchName on v1 Get).

Usage: responder.py [--host 127.0.0.1] [--port 0] [--community public]
                    [--timeout 300]
"""

import argparse
import socket
import sys

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context
from pysnmp.proto import rfc1902

TEST_ARC = (1, 3, 6, 1, 4, 1, 99999, 1)

# (subid, syntax instance with value, max-access)
#
# CAUTION (compliance.md Appendix A.3): pyasn1 0.6.3 encodes Integer32
# values at negative power-of-two boundaries (-128, -32768, -8388608,
# -2^31) NON-minimally, which the asn1 library correctly rejects per
# X.690 §8.3.2 — qsnmp drops such datagrams. Never use those values in
# pysnmp-originated test data unless the test asserts the drop.
# -12345 (0xcfc7, minimal) is safe and still exercises negatives.
TEST_OBJECTS = [
    (1, rfc1902.OctetString("qsnmp interop fixture"), "read-only"),
    (2, rfc1902.Integer32(-12345), "read-only"),
    (3, rfc1902.OctetString("initial"), "read-write"),
    (4, rfc1902.Counter32(4294967295), "read-only"),
    (5, rfc1902.Gauge32(1000000), "read-only"),
    (6, rfc1902.TimeTicks(123456789), "read-only"),
    (7, rfc1902.IpAddress("192.0.2.1"), "read-only"),
    (8, rfc1902.Counter64(18446744073709551615), "read-only"),
    (9, rfc1902.ObjectIdentifier((1, 3, 6, 1, 4, 1, 99999, 1, 1, 0)), "read-only"),
    (10, rfc1902.Integer32(0), "read-write"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0, help="0 = ephemeral")
    parser.add_argument("--community", default="public")
    parser.add_argument(
        "--timeout", type=float, default=300.0,
        help="self-terminate after N seconds (orphan-process guard)",
    )
    args = parser.parse_args()

    snmp_engine = engine.SnmpEngine()

    # Pre-bind the socket ourselves so the ephemeral port is known before
    # the asyncio loop starts.
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    host, port = sock.getsockname()

    config.add_transport(
        snmp_engine, udp.DOMAIN_NAME, udp.UdpTransport().open_server_mode(sock=sock)
    )

    # community string -> securityName "interop", for SNMPv1 (securityModel
    # 1) and SNMPv2c (securityModel 2)
    config.add_v1_system(snmp_engine, "interop", args.community)
    for security_model in (1, 2):
        config.add_vacm_user(
            snmp_engine, security_model, "interop", "noAuthNoPriv",
            readSubTree=(1, 3, 6), writeSubTree=(1, 3, 6),
        )

    snmp_context = context.SnmpContext(snmp_engine)

    # Deterministic test objects under TEST_ARC.
    mib_builder = snmp_context.get_mib_instrum().get_mib_builder()
    MibScalar, MibScalarInstance = mib_builder.import_symbols(
        "SNMPv2-SMI", "MibScalar", "MibScalarInstance"
    )
    symbols = {}
    for subid, syntax, access in TEST_OBJECTS:
        symbols[f"qsnmpTest{subid}"] = MibScalar(
            TEST_ARC + (subid,), syntax.clone()
        ).set_max_access(access)
        symbols[f"qsnmpTest{subid}Instance"] = MibScalarInstance(
            TEST_ARC + (subid,), (0,), syntax
        )
    mib_builder.export_symbols("__QSNMP-TEST-MIB", **symbols)

    cmdrsp.GetCommandResponder(snmp_engine, snmp_context)
    cmdrsp.NextCommandResponder(snmp_engine, snmp_context)
    cmdrsp.BulkCommandResponder(snmp_engine, snmp_context)
    cmdrsp.SetCommandResponder(snmp_engine, snmp_context)

    print(f"READY {host} {port}", flush=True)

    snmp_engine.transport_dispatcher.job_started(1)
    try:
        snmp_engine.open_dispatcher(args.timeout)
    except KeyboardInterrupt:
        pass
    finally:
        snmp_engine.close_dispatcher()
    return 0


if __name__ == "__main__":
    sys.exit(main())
