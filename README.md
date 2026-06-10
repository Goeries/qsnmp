# qsnmp — asynchronous SNMP for Qt 6

[![CI](https://github.com/Goeries/qsnmp/actions/workflows/ci.yml/badge.svg)](https://github.com/Goeries/qsnmp/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![C++23](https://img.shields.io/badge/C%2B%2B-23-00599C.svg)](https://en.cppreference.com/w/cpp/23)
![Qt6](https://img.shields.io/badge/Qt-6-41cd52.svg)

> **Status: under construction.** The Manager and Agent APIs below work and
> are tested (unit + pysnmp interop); SNMPv3 is in progress. Nothing is
> stable until a tagged release.

An ergonomic, RFC-compliant asynchronous SNMP library for C++23 and Qt 6,
providing both an SNMP **Manager** and an SNMP **Agent** (v1 + v2c, v3 in
progress). Header-only, built on [asn1](https://github.com/Goeries/asn1)
(BER codec) and [QtCoroutine](https://github.com/Goeries/qtcoroutine)
(C++23 coroutines for Qt), with `QUdpSocket` as the transport.

```cpp
#include <qsnmp/qsnmp.hpp>

QtCoroutine::QTask<void> printSysDescr(std::stop_token st) {
    qsnmp::QSnmpSession session({
        .target = {QHostAddress("192.0.2.1")},   // port defaults to 161
        .version = qsnmp::Version::V2c,
        .community = "public",
    });

    auto result = co_await session.get({*qsnmp::Oid::fromString("1.3.6.1.2.1.1.1.0")}, st);
    if (!result) {
        qWarning() << result.error().text();     // typed: Transport/Decode/AgentError/Mismatch
        co_return;
    }
    for (const qsnmp::VarBind & vb : *result)
        qInfo() << vb.oid.toString() << "=" << vb.value.toString();
}
```

## The Manager: QSnmpSession

One session per target agent. Coroutine verbs, each returning
`QTask<std::expected<QList<VarBind>, QSnmpError>>`:

| Verb | Notes |
|---|---|
| `get(oids)` | RFC 3416 §4.2.1 |
| `getNext(oids)` | §4.2.2 |
| `getBulk(oids, nonRepeaters, maxRepetitions)` | §4.2.3; v2c only — rejected up front on v1 sessions, no silent downgrade |
| `set(varbinds)` | §4.2.5 |
| `walk(root, options)` | subtree retrieval: getNext on v1, getBulk on v2c (`options.useGetBulk = false` to force getNext); terminates on `endOfMibView` / subtree exit; aborts looping agents (non-increasing OIDs) |
| `sendInform(trapOid, varbinds)` | acknowledged notification (§4.2.6/7); `sysUpTime.0` and `snmpTrapOID.0` prepended automatically; the transport's retransmission machinery doubles as the delivery guarantee |

Every request gets per-attempt timeout × retransmission (default 1 s × 3,
configurable per session), request-id correlation with any number of
requests in flight, source-endpoint verification, and a community
authenticity gate: a response whose community does not match is *discarded*
(RFC 1157 §4.1.1) without consuming the pending request — unauthenticated
noise cannot abort live requests.

Cancellation is `std::stop_token` end to end:

```cpp
std::stop_source stop;
auto task = session.walk(*qsnmp::Oid::fromString("1.3.6.1.2.1.2"), {}, stop.get_token());
// ... stop.request_stop() from anywhere; the task settles promptly.
```

### Receiving traps and informs: QSnmpTrapListener

```cpp
qsnmp::QSnmpTrapListener traps;
traps.listener().setBufferLimit(256);            // flood protection, drop-oldest
if (auto ok = traps.start(QHostAddress::AnyIPv4, 162); !ok)
    qFatal("bind: %s", qPrintable(ok.error()));

for (;;) {
    auto n = co_await traps.next(st);
    if (!n) break;                               // cancelled
    qInfo() << (n->isInform ? "INFORM" : "TRAP") << "from" << n->source.toString()
            << n->trapOid.toString() << n->varbinds.size() << "varbinds";
}
```

Notifications are normalized across versions: v1 Trap-PDUs keep their
original fields in `.v1` and get a `trapOid` synthesized per RFC 3584 §3.1;
v2c traps and informs carry theirs from `snmpTrapOID.0`. **Informs are
acknowledged automatically** (Response with the same request-id and
varbinds, RFC 3416 §4.2.7) before `next()` returns them — verified against
pysnmp's notification originator.

## Error philosophy: `std::expected` end to end

Failures are values, never exceptions. Every operation resolves to
`std::expected<T, QSnmpError>` with a typed `kind()`:

- **Transport** — timeout (with attempt count), cancellation, socket errors
- **Decode** — the request would not encode, or the response is not valid BER
- **AgentError** — `error-status != noError`, with the 1-based `errorIndex()`
  and the failing OID resolved against the request
- **Mismatch** — well-formed but not a valid response (wrong PDU type,
  version, request-id echo)

v2c per-varbind exceptions (`noSuchObject`, `noSuchInstance`,
`endOfMibView`) are **not errors** — they stay in the returned varbinds and
are queried via `Value::isException()`. The same `std::expected` discipline
runs through the codec (`asn1::error` with byte offsets) and the transport.

Non-coroutine code consumes tasks via `.then()` / `.onError()` /
`.toFuture()`, or blocks with `QtCoroutine::waitFor()` (CLI tools, tests).

## Thread affinity

qsnmp follows QtCoroutine's threading contract: **a session, transport,
listener — and every coroutine it returns — belongs to the thread that
created it**, which must run an event loop. There is no internal locking;
run one session per thread (sessions are cheap — one UDP socket each).
Inputs from other threads are safe where documented: `request_stop()` on a
`std::stop_source` may be called from anywhere and the resume is marshalled
back to the owning thread. A session must outlive the tasks it returned;
to shut down, request stop, let the tasks settle, then destroy.

## The Agent

*Under construction — docs land with the agent engine examples.* The
transport primitive (`QSnmpDatagramListener`) and the codec layer
(`qsnmp::Message` and friends) the agent builds on are documented in
`docs/design-transport.md` and `docs/design-codec.md`.

## Examples

Configure with `-DQSNMP_BUILD_EXAMPLES=ON`:

| Program | Shows |
|---|---|
| `qsnmpget` | session config, `get`, typed-error exit codes, `waitFor` bridge |
| `qsnmpwalk` | `walk` with version-adaptive iteration, `--no-bulk`, result caps |
| `qsnmptrapd` | trap/inform receive loop, normalized notifications, automatic inform acks |

```sh
./examples/qsnmpget -c public 192.0.2.1 1.3.6.1.2.1.1.1.0
./examples/qsnmpwalk -v 1 192.0.2.1 1.3.6.1.2.1.1
./examples/qsnmptrapd -p 10162    # unprivileged port for experiments
```

## Version support

| Version | Status |
|---|---|
| SNMPv1 (RFC 1157) | supported (Manager + traps) |
| SNMPv2c (RFC 1901/3416) | supported (Manager + traps/informs) |
| SNMPv3/USM (RFC 3411–3414) | in progress |

## Design documents

- `docs/design-transport.md` — datagram pump, request correlation, retry/cancellation
- `docs/design-session.md` — Manager session, error mapping, trap listener
- `docs/design-codec.md` — value types and wire format on top of asn1
- `docs/design-agent.md` — agent engine
- `docs/design-v3-usm.md` — SNMPv3/USM (in progress)
- `docs/compliance.md` — RFC requirement matrix with test cross-references

## Requirements

- C++23 — GCC >= 14.2 (Clang 18 with libstdc++ lacks `std::expected`)
- Qt 6 (Core, Network; Test for the test suite)
- CMake 3.22+

## Building

```sh
git clone --recurse-submodules <this-repo>
cmake -S . -B build -G Ninja -DCMAKE_CXX_COMPILER=g++-14
cmake --build build
ctest --test-dir build
```

## License

[MIT](LICENSE)
