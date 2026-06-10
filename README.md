# qsnmp — asynchronous SNMP for Qt 6

> **Status: under construction.** Nothing below is stable yet.

An ergonomic, RFC-compliant asynchronous SNMP library for C++23 and Qt 6,
providing both an SNMP **Manager** and an SNMP **Agent**. Built on
[asn1](https://github.com/Goeries/asn1) (BER codec) and
[QtCoroutine](https://github.com/Goeries/qtcoroutine) (C++23 coroutines for
Qt), with `QUdpSocket` as the transport.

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
