#!/usr/bin/env python3
"""pysnmp interop fixture: notification receiver (v1 traps, v2c traps and
informs) on a loopback ephemeral port.

Prints "READY <host> <port>" once listening, then one line per received
notification:

    NOTIF trapoid=<dotted-or-empty> nvb=<count> <oid>=<value> ...

pysnmp normalizes v1 Trap-PDUs to v2c parameters internally (RFC 3584
§3.1), so the line format is version-independent; the snmpTrapOID.0
varbind carries the (possibly synthesized) trap OID. Informs are
acknowledged automatically by pysnmp's NotificationReceiver.

Usage: notif_receiver.py [--host 127.0.0.1] [--port 0]
                         [--community public] [--timeout 300]
"""

import argparse
import socket
import sys

from pysnmp.carrier.asyncio.dgram import udp
from pysnmp.entity import config, engine
from pysnmp.entity.rfc3413 import ntfrcv

SNMP_TRAP_OID_0 = "1.3.6.1.6.3.1.1.4.1.0"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--community", default="public")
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
    config.add_v1_system(snmp_engine, "interop", args.community)

    def on_notification(engine_, state_ref, context_engine_id, context_name,
                        var_binds, cb_ctx):
        trap_oid = ""
        rendered = []
        for name, value in var_binds:
            dotted = ".".join(str(x) for x in tuple(name))
            rendered.append(f"{dotted}={value.prettyPrint()}")
            if dotted == SNMP_TRAP_OID_0:
                trap_oid = value.prettyPrint()
        print(f"NOTIF trapoid={trap_oid} nvb={len(var_binds)} " + " ".join(rendered),
              flush=True)

    ntfrcv.NotificationReceiver(snmp_engine, on_notification)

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
