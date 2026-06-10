#!/usr/bin/env python3
"""SNMPv3 manager driven by test_interop_v3.cpp (task #6 interop evidence).

Performs engine discovery + time sync + one authenticated (and optionally
encrypted) GET against a qsnmp-built authoritative engine, then prints the
retrieved value. pysnmp does all USM processing on this side, so a successful
exchange proves that qsnmp's signing/encryption is accepted by an independent
implementation and vice versa.

Usage:
  v3_manager.py PORT USER SECLEVEL OID
    SECLEVEL: noAuthNoPriv | authNoPriv-md5 | authNoPriv-sha |
              authPriv-sha-aes | authPriv-md5-des
Credentials are fixed (shared with the C++ side):
  auth password: "maplesyrup-auth", priv password: "maplesyrup-priv"

Output on success:  VALUE <string form of the varbind value>
Output on failure:  ERROR <diagnostic>   (exit code 1)
"""

import asyncio
import sys

from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,  # noqa: F401  (import parity with other helpers)
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
    usmAesCfb128Protocol,
    usmDESPrivProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
)

AUTH_PASSWORD = "maplesyrup-auth"
PRIV_PASSWORD = "maplesyrup-priv"


def make_user(name: str, seclevel: str) -> UsmUserData:
    if seclevel == "noAuthNoPriv":
        return UsmUserData(name)
    if seclevel == "authNoPriv-md5":
        return UsmUserData(name, authKey=AUTH_PASSWORD, authProtocol=usmHMACMD5AuthProtocol)
    if seclevel == "authNoPriv-sha":
        return UsmUserData(name, authKey=AUTH_PASSWORD, authProtocol=usmHMACSHAAuthProtocol)
    if seclevel == "authPriv-sha-aes":
        return UsmUserData(
            name,
            authKey=AUTH_PASSWORD,
            privKey=PRIV_PASSWORD,
            authProtocol=usmHMACSHAAuthProtocol,
            privProtocol=usmAesCfb128Protocol,
        )
    if seclevel == "authPriv-md5-des":
        return UsmUserData(
            name,
            authKey=AUTH_PASSWORD,
            privKey=PRIV_PASSWORD,
            authProtocol=usmHMACMD5AuthProtocol,
            privProtocol=usmDESPrivProtocol,
        )
    raise SystemExit(f"ERROR unknown security level {seclevel}")


async def main() -> int:
    port, user, seclevel, oid = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
    engine = SnmpEngine()
    try:
        error_indication, error_status, error_index, varbinds = await get_cmd(
            engine,
            make_user(user, seclevel),
            await UdpTransportTarget.create(("127.0.0.1", port), timeout=3, retries=1),
            ContextData(),
            ObjectType(ObjectIdentity(oid)),
        )
    finally:
        engine.close_dispatcher()
    if error_indication:
        print(f"ERROR {error_indication}")
        return 1
    if error_status:
        print(f"ERROR status={error_status.prettyPrint()} index={error_index}")
        return 1
    for name, value in varbinds:
        print(f"VALUE {value.prettyPrint()}")
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
