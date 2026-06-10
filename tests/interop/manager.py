#!/usr/bin/env python3
"""pysnmp interop fixture: SNMP v1/v2c command-generator (manager) CLI.

Issues a single SNMP operation against a target agent (the future qsnmp
Agent) and prints results in a stable, machine-parseable format:

    READY                                  (after transport setup, flushed)
    <oid> = <Type>: <prettyPrint value>    (one line per var-bind)
    ERROR status=<n>(<name>) index=<m>     (non-zero error-status responses)

Exit codes: 0 = SNMP exchange completed (including non-zero error-status,
which tests assert on), 2 = transport-level failure (timeout, unreachable),
3 = usage error.

Usage:
    manager.py --port N [--host 127.0.0.1] [--version 1|2c]
               [--community public] [--timeout 2] [--retries 1]
               get|getnext|walk OID [OID...]
    manager.py ... getbulk NONREP MAXREP OID [OID...]
    manager.py ... set OID TYPE:VALUE [OID TYPE:VALUE ...]

SET value types: i=Integer32 u=Gauge32 c=Counter32 C=Counter64 s=OctetString
                 x=OctetString(hex) o=ObjectIdentifier t=TimeTicks a=IpAddress
"""

import argparse
import asyncio
import sys

from pysnmp.hlapi.v1arch.asyncio import (
    CommunityData,
    SnmpDispatcher,
    UdpTransportTarget,
    bulk_cmd,
    get_cmd,
    next_cmd,
    set_cmd,
    walk_cmd,
)
from pysnmp.proto import rfc1902

VALUE_TYPES = {
    "i": lambda v: rfc1902.Integer32(int(v)),
    "u": lambda v: rfc1902.Gauge32(int(v)),
    "c": lambda v: rfc1902.Counter32(int(v)),
    "C": lambda v: rfc1902.Counter64(int(v)),
    "s": lambda v: rfc1902.OctetString(v),
    "x": lambda v: rfc1902.OctetString(hexValue=v),
    "o": lambda v: rfc1902.ObjectIdentifier(v),
    "t": lambda v: rfc1902.TimeTicks(int(v)),
    "a": lambda v: rfc1902.IpAddress(v),
}


# pysnmp's v1arch decoder yields RFC 1155 class names for some types;
# normalize to the canonical SNMPv2-SMI names so assertions are
# version-independent.
TYPE_NAMES = {
    "Integer": "Integer32",
    "Counter": "Counter32",
    "Gauge": "Gauge32",
    "Unsigned": "Unsigned32",
}


def oid_str(oid) -> str:
    """Render an OID (plain ObjectIdentifier or MIB-resolved ObjectIdentity)
    in numeric dotted form."""
    try:
        return ".".join(map(str, oid.asTuple()))
    except AttributeError:
        return oid.prettyPrint()


def parse_set_value(spec: str):
    type_code, sep, value = spec.partition(":")
    if not sep or type_code not in VALUE_TYPES:
        print(f"bad TYPE:VALUE spec: {spec!r}", file=sys.stderr)
        sys.exit(3)
    return VALUE_TYPES[type_code](value)


def print_var_binds(var_binds) -> None:
    for oid, value in var_binds:
        type_name = value.__class__.__name__
        type_name = TYPE_NAMES.get(type_name, type_name)
        print(f"{oid_str(oid)} = {type_name}: {value.prettyPrint()}")


def report(error_indication, error_status, error_index, var_binds) -> int:
    if error_indication:
        print(f"TRANSPORT-ERROR {error_indication}", file=sys.stderr)
        return 2
    if error_status:
        print(f"ERROR status={int(error_status)}({error_status.prettyPrint()}) "
              f"index={int(error_index)}")
    print_var_binds(var_binds)
    return 0


async def run(args) -> int:
    dispatcher = SnmpDispatcher()
    auth = CommunityData(args.community, mpModel=0 if args.version == "1" else 1)
    target = await UdpTransportTarget.create(
        (args.host, args.port), timeout=args.timeout, retries=args.retries
    )
    print("READY", flush=True)

    try:
        if args.op == "get":
            result = await get_cmd(dispatcher, auth, target,
                                   *[(oid, None) for oid in args.args])
            return report(*result)

        if args.op == "getnext":
            result = await next_cmd(dispatcher, auth, target,
                                    *[(oid, None) for oid in args.args])
            return report(*result)

        if args.op == "getbulk":
            if len(args.args) < 3:
                print("getbulk needs NONREP MAXREP OID...", file=sys.stderr)
                return 3
            non_rep, max_rep = int(args.args[0]), int(args.args[1])
            result = await bulk_cmd(dispatcher, auth, target, non_rep, max_rep,
                                    *[(oid, None) for oid in args.args[2:]])
            return report(*result)

        if args.op == "set":
            if len(args.args) % 2:
                print("set needs OID TYPE:VALUE pairs", file=sys.stderr)
                return 3
            var_binds = [(args.args[i], parse_set_value(args.args[i + 1]))
                         for i in range(0, len(args.args), 2)]
            result = await set_cmd(dispatcher, auth, target, *var_binds)
            return report(*result)

        if args.op == "walk":
            rc = 0
            async for (error_indication, error_status, error_index,
                       var_bind_table) in walk_cmd(
                    dispatcher, auth, target, (args.args[0], None),
                    lexicographicMode=False):
                rc = report(error_indication, error_status, error_index,
                            var_bind_table)
                if rc or error_status:
                    break
            return rc

        print(f"unknown op {args.op!r}", file=sys.stderr)
        return 3
    finally:
        dispatcher.transport_dispatcher.close_dispatcher()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--version", choices=["1", "2c"], default="2c")
    parser.add_argument("--community", default="public")
    parser.add_argument("--timeout", type=float, default=2.0)
    parser.add_argument("--retries", type=int, default=1)
    parser.add_argument("op",
                        choices=["get", "getnext", "getbulk", "set", "walk"])
    parser.add_argument("args", nargs="+")
    args = parser.parse_args()

    if args.op == "getbulk" and args.version == "1":
        print("getbulk does not exist in SNMPv1 (RFC 3416 §3)", file=sys.stderr)
        return 3

    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
