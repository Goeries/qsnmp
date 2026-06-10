#!/usr/bin/env python3
"""Pure-python self-test of the interop harness prototypes.

Spawns responder.py on an ephemeral loopback port, waits for its READY line
(the same protocol the future CTest fixture will use), then drives the full
v1/v2c operation matrix through manager.py and asserts on the output.

This proves both harness sides work before qsnmp exists, and records
pysnmp's reference behavior for the RFC 3584 §4.4 v2->v1 coexistence rules
(Counter64 skipped on v1 walk, noSuchName on v1 get of a Counter64 object,
v2c exceptions vs v1 error-status for missing objects).

Exit code 0 iff every case passes.
"""

import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).parent
PYTHON = sys.executable
ARC = "1.3.6.1.4.1.99999.1"

passed = []
failed = []


def start_responder():
    proc = subprocess.Popen(
        [PYTHON, "-u", str(HERE / "responder.py"), "--timeout", "120"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    deadline = time.time() + 15
    line = ""
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line.startswith("READY"):
            _, host, port = line.split()
            return proc, host, int(port)
        if proc.poll() is not None:
            break
    sys.stderr.write(f"responder failed to become ready: {line!r}\n")
    sys.stderr.write(proc.stderr.read() if proc.stderr else "")
    proc.kill()
    sys.exit(1)


def manager(port, version, *cli):
    cmd = [PYTHON, "-u", str(HERE / "manager.py"), "--port", str(port),
           "--version", version, *cli]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def check(name, result, expect_rc=0, contains=(), absent=()):
    problems = []
    if result.returncode != expect_rc:
        problems.append(f"rc={result.returncode} want {expect_rc}")
    for needle in contains:
        if needle not in result.stdout:
            problems.append(f"missing {needle!r}")
    for needle in absent:
        if needle in result.stdout:
            problems.append(f"unexpected {needle!r}")
    if problems:
        failed.append(name)
        print(f"FAIL {name}: {'; '.join(problems)}")
        print(f"  stdout: {result.stdout!r}")
        print(f"  stderr: {result.stderr.strip()!r}")
    else:
        passed.append(name)
        print(f"ok   {name}")


def main():
    proc, host, port = start_responder()
    print(f"responder up on {host}:{port}")
    try:
        for v in ("1", "2c"):
            # --- GET: every scalar type round-trips ---
            check(f"v{v} get string", manager(port, v, "get", f"{ARC}.1.0"),
                  contains=["OctetString: qsnmp interop fixture"])
            check(f"v{v} get negative int", manager(port, v, "get", f"{ARC}.2.0"),
                  contains=["Integer32: -12345"])
            check(f"v{v} get counter32 max", manager(port, v, "get", f"{ARC}.4.0"),
                  contains=["Counter32: 4294967295"])
            check(f"v{v} get gauge", manager(port, v, "get", f"{ARC}.5.0"),
                  contains=["Gauge32: 1000000"])
            check(f"v{v} get timeticks", manager(port, v, "get", f"{ARC}.6.0"),
                  contains=["TimeTicks: 123456789"])
            check(f"v{v} get ipaddress", manager(port, v, "get", f"{ARC}.7.0"),
                  contains=["IpAddress: 192.0.2.1"])
            check(f"v{v} get oid", manager(port, v, "get", f"{ARC}.9.0"),
                  contains=["ObjectIdentifier: 1.3.6.1.4.1.99999.1.1.0"])
            check(f"v{v} get sysDescr", manager(port, v, "get", "1.3.6.1.2.1.1.1.0"),
                  contains=["1.3.6.1.2.1.1.1.0 = "])

            # --- GETNEXT ---
            check(f"v{v} getnext", manager(port, v, "getnext", f"{ARC}.1"),
                  contains=[f"{ARC}.1.0 = OctetString: qsnmp interop fixture"])

            # --- SET on writables, then GET back ---
            check(f"v{v} set string", manager(port, v, "set", f"{ARC}.3.0", f"s:hello-v{v}"),
                  contains=[f"OctetString: hello-v{v}"])
            check(f"v{v} get-after-set string", manager(port, v, "get", f"{ARC}.3.0"),
                  contains=[f"OctetString: hello-v{v}"])
            check(f"v{v} set int", manager(port, v, "set", f"{ARC}.10.0", f"i:4{v[0]}"),
                  contains=[f"Integer32: 4{v[0]}"])

        # --- version-divergent behavior (RFC 3584 §4.4 reference data) ---
        # v2c: Counter64 readable
        check("v2c get counter64 max", manager(port, "2c", "get", f"{ARC}.8.0"),
              contains=["Counter64: 18446744073709551615"])
        # v1: Counter64 object must look nonexistent -> noSuchName(2)
        check("v1 get counter64 -> noSuchName", manager(port, "1", "get", f"{ARC}.8.0"),
              contains=["ERROR status=2(noSuchName)"])
        # v1 walk skips the Counter64 row entirely
        check("v1 walk skips counter64", manager(port, "1", "walk", ARC),
              contains=[f"{ARC}.1.0", f"{ARC}.9.0"], absent=[f"{ARC}.8.0"])
        # v2c walk includes it
        check("v2c walk includes counter64", manager(port, "2c", "walk", ARC),
              contains=[f"{ARC}.8.0 = Counter64: 18446744073709551615"])

        # missing object: v1 -> error-status, v2c -> exception varbind
        check("v1 get missing -> noSuchName",
              manager(port, "1", "get", f"{ARC}.99.0"),
              contains=["ERROR status=2(noSuchName)"])
        check("v2c get missing -> NoSuchObject/Instance",
              manager(port, "2c", "get", f"{ARC}.99.0"),
              contains=["NoSuch"])

        # set on read-only object
        check("v2c set read-only -> error",
              manager(port, "2c", "set", f"{ARC}.2.0", "i:1"),
              contains=["ERROR status="])
        check("v1 set read-only -> error",
              manager(port, "1", "set", f"{ARC}.2.0", "i:1"),
              contains=["ERROR status="])

        # KNOWN PYSNMP QUIRK: a type-mismatched SET (int value on a string
        # object) is ACCEPTED and coerced by the pysnmp agent instead of
        # answering wrongType(7) per RFC 3416 §4.2.5. Documented here so
        # nobody copies the behavior into qsnmp; the qsnmp Agent test for
        # this must run against qsnmp itself and assert wrongType(7).
        check("v2c set wrong type (pysnmp coerces - quirk)",
              manager(port, "2c", "set", f"{ARC}.3.0", "i:1"),
              contains=["OctetString: 1"])
        # restore the string scalar for later walk assertions
        check("v2c restore string", manager(port, "2c", "set", f"{ARC}.3.0", "s:restored"),
              contains=["OctetString: restored"])
        # set on a nonexistent instance must produce an error-status
        check("v2c set missing -> error",
              manager(port, "2c", "set", f"{ARC}.99.0", "i:1"),
              contains=["ERROR status="])

        # --- GETBULK (v2c only) ---
        check("v2c getbulk", manager(port, "2c", "getbulk", "0", "4", ARC),
              contains=[f"{ARC}.1.0", f"{ARC}.2.0", f"{ARC}.3.0", f"{ARC}.4.0"])
        check("v2c getbulk nonrep",
              manager(port, "2c", "getbulk", "1", "3", "1.3.6.1.2.1.1.1", ARC),
              contains=["1.3.6.1.2.1.1.1.0", f"{ARC}.1.0", f"{ARC}.2.0", f"{ARC}.3.0"]),
        check("v1 getbulk rejected client-side",
              manager(port, "1", "getbulk", "0", "4", ARC), expect_rc=3)

        # end of MIB view via walk beyond last object: must terminate (rc 0)
        check("v2c walk terminates at subtree end",
              manager(port, "2c", "walk", ARC), contains=[f"{ARC}.10.0"])

        # wrong community: must time out (agent drops silently)
        check("wrong community times out",
              manager(port, "2c", "--community", "wrong", "--timeout", "1",
                      "--retries", "0", "get", f"{ARC}.1.0"),
              expect_rc=2)
    finally:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()

    print(f"\n{len(passed)} passed, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
