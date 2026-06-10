#!/usr/bin/env python3
"""pysnmp interop fixture: SNMPv3/USM command responder on loopback.

Same READY protocol and test MIB as responder.py (imported from it), with
USM users covering the product-level matrix of task #7(d):

    usr-none        noAuthNoPriv
    usr-md5         authNoPriv  HMAC-MD5-96
    usr-sha         authNoPriv  HMAC-SHA-96
    usr-sha256      authNoPriv  HMAC-192-SHA-256 (RFC 7860)
    usr-md5-des     authPriv    MD5  + CBC-DES
    usr-sha-des     authPriv    SHA1 + CBC-DES
    usr-sha-aes     authPriv    SHA1 + CFB128-AES-128
    usr-sha256-aes  authPriv    SHA256 + CFB128-AES-128

Auth password: "authpass-1", priv password: "privpass-1" (>= 8 octets as
pysnmp requires). Requires pysnmpcrypto for the priv users.

Usage: responder_v3.py [--host 127.0.0.1] [--port 0] [--timeout 300]
"""

import argparse
import socket
import sys

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import cmdrsp, context

from responder import TEST_ARC, TEST_OBJECTS  # single-source test MIB

AUTH_PASSWORD = "authpass-1"
PRIV_PASSWORD = "privpass-1"

USERS = [
    ("usr-none", None, None, "noAuthNoPriv"),
    ("usr-md5", config.USM_AUTH_HMAC96_MD5, None, "authNoPriv"),
    ("usr-sha", config.USM_AUTH_HMAC96_SHA, None, "authNoPriv"),
    ("usr-sha256", config.USM_AUTH_HMAC192_SHA256, None, "authNoPriv"),
    ("usr-md5-des", config.USM_AUTH_HMAC96_MD5, config.USM_PRIV_CBC56_DES, "authPriv"),
    ("usr-sha-des", config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CBC56_DES, "authPriv"),
    ("usr-sha-aes", config.USM_AUTH_HMAC96_SHA, config.USM_PRIV_CFB128_AES, "authPriv"),
    ("usr-sha256-aes", config.USM_AUTH_HMAC192_SHA256, config.USM_PRIV_CFB128_AES,
     "authPriv"),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args()

    snmp_engine = engine.SnmpEngine()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.host, args.port))
    host, port = sock.getsockname()

    config.add_transport(
        snmp_engine, udp.DOMAIN_NAME, udp.UdpTransport().open_server_mode(sock=sock)
    )

    for name, auth, priv, level in USERS:
        if auth is None:
            config.add_v3_user(snmp_engine, name)
        elif priv is None:
            config.add_v3_user(snmp_engine, name, auth, AUTH_PASSWORD)
        else:
            config.add_v3_user(snmp_engine, name, auth, AUTH_PASSWORD,
                               priv, PRIV_PASSWORD)
        config.add_vacm_user(snmp_engine, 3, name, level,
                             readSubTree=(1, 3, 6), writeSubTree=(1, 3, 6))

    snmp_context = context.SnmpContext(snmp_engine)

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
