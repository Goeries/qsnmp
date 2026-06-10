#!/usr/bin/env python3
"""pysnmp interop fixture: one-shot notification originator.

Sends a fixed test notification to the target (the qsnmp QSnmpTrapListener
under test): snmpTrapOID 1.3.6.1.4.1.99999.0.1, sysUpTime 123456, one
payload varbind 1.3.6.1.4.1.99999.1.1.0 = OctetString("notif-payload").

For --version 1 pysnmp translates the v2c notification parameters to a v1
Trap-PDU per RFC 3584 §3.2 (enterprise 1.3.6.1.4.1.99999,
generic-trap enterpriseSpecific(6), specific-trap 1).

Exit codes: 0 = sent (for informs: acknowledgment RECEIVED), 2 = failure
(for informs: no ack — the listener under test failed RFC 3416 §4.2.7),
3 = usage error.

Usage: send_notif.py --port N [--host 127.0.0.1] --type trap|inform
                     [--version 1|2c] [--community public] [--timeout 5]
"""

import argparse
import asyncio
import sys

from pysnmp.hlapi.v1arch.asyncio import (
    CommunityData,
    ObjectIdentity,
    ObjectType,
    SnmpDispatcher,
    UdpTransportTarget,
    send_notification,
)
from pysnmp.proto import rfc1902

TRAP_OID = "1.3.6.1.4.1.99999.0.1"
SYS_UPTIME_0 = "1.3.6.1.2.1.1.3.0"
SNMP_TRAP_OID_0 = "1.3.6.1.6.3.1.1.4.1.0"
PAYLOAD_OID = "1.3.6.1.4.1.99999.1.1.0"


async def run(args) -> int:
    dispatcher = SnmpDispatcher()
    auth = CommunityData(args.community, mpModel=0 if args.version == "1" else 1)
    target = await UdpTransportTarget.create(
        (args.host, args.port), timeout=args.timeout, retries=0
    )
    try:
        # Varbinds are wrapped in ObjectType/ObjectIdentity: pysnmp 7.1.27's
        # v1arch send_notification crashes with UnboundLocalError on plain
        # (oid, value) tuples (inputVarBinds only assigned on the lookupMib
        # branch, ntforg.py:231) — see compliance.md Appendix A.4.
        error_indication, error_status, error_index, _ = await send_notification(
            dispatcher,
            auth,
            target,
            args.type,
            ObjectType(ObjectIdentity(SYS_UPTIME_0), rfc1902.TimeTicks(123456)),
            ObjectType(ObjectIdentity(SNMP_TRAP_OID_0),
                       rfc1902.ObjectIdentifier(TRAP_OID)),
            ObjectType(ObjectIdentity(PAYLOAD_OID),
                       rfc1902.OctetString("notif-payload")),
        )
    finally:
        dispatcher.transport_dispatcher.close_dispatcher()
    if error_indication:
        print(f"FAIL {error_indication}", file=sys.stderr)
        return 2
    if error_status:
        print(f"FAIL error-status {error_status}", file=sys.stderr)
        return 2
    print("SENT", flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--type", choices=["trap", "inform"], required=True)
    parser.add_argument("--version", choices=["1", "2c"], default="2c")
    parser.add_argument("--community", default="public")
    parser.add_argument("--timeout", type=float, default=5.0)
    args = parser.parse_args()

    if args.type == "inform" and args.version == "1":
        print("informs do not exist in SNMPv1 (RFC 3416 §4.2.7)", file=sys.stderr)
        return 3

    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
