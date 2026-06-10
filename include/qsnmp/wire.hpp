// qsnmp/wire.hpp — SNMP wire format (v1 + v2c) as asn1 aggregates.
//
// This is the 1:1 BER mapping layer: every struct mirrors the ASN.1 module in
// RFC 1157 (SNMPv1) / RFC 3416 (SNMPv2 protocol operations) positionally, so
// the asn1 library's automatic aggregate <-> SEQUENCE mapping does the codec
// work. No Qt types here; the Qt-facing owning API lives one layer up.
//
// Ownership: decode() is ZERO-COPY — asn1::bytes fields (community, OCTET
// STRING / IpAddress / Opaque values) are views into the input datagram. The
// caller must keep that buffer alive, or call to_owned(message &) to detach.
//
// Integer fields are deliberately plain std::int32_t, never C++ enums: the
// asn1 library maps enums to ENUMERATED (tag 10), while SNMP requires
// INTEGER (tag 2) on the wire. Named constants for versions, error-status
// and trap codes live in the public layer.
#pragma once

#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

#include <asn1/asn1.hpp>

namespace qsnmp::wire {

// --- application-class types (RFC 2578 §7.1) ----------------------------- //

using ip_address = asn1::implicit<0, asn1::bytes, asn1::tag_class::application>; // exactly 4 octets
using counter32 = asn1::implicit<1, std::uint32_t, asn1::tag_class::application>;
using gauge32 = asn1::implicit<2, std::uint32_t, asn1::tag_class::application>;
using unsigned32 = gauge32; // RFC 2578 §7.1.11: same tag [APPLICATION 2]
using time_ticks = asn1::implicit<3, std::uint32_t, asn1::tag_class::application>;
using opaque = asn1::implicit<4, asn1::bytes, asn1::tag_class::application>;
using counter64 = asn1::implicit<6, std::uint64_t, asn1::tag_class::application>;

// --- v2c exception markers (RFC 3416 §4.2.1) ------------------------------ //

using no_such_object = asn1::implicit<0, asn1::null_t>;
using no_such_instance = asn1::implicit<1, asn1::null_t>;
using end_of_mib_view = asn1::implicit<2, asn1::null_t>;

// --- ObjectSyntax (RFC 3416 §3, RFC 2578 §7.1) ----------------------------- //
//
// The std::int32_t alternative is SMIv2 Integer32; asn1::bytes is OCTET
// STRING; asn1::oid is ObjectIdentifier. The three exception markers are only
// valid in v2c Response varbinds, and counter64 only in v2c — enforced by the
// public layer's validate(), not here (real-world agents are sloppy; refusing
// the whole datagram at the codec layer would hurt interop).
using value = std::variant<asn1::null_t, std::int32_t, asn1::bytes, asn1::oid, ip_address, counter32, gauge32,
                           time_ticks, opaque, counter64, no_such_object, no_such_instance, end_of_mib_view>;

struct var_bind {
    asn1::oid name;
    value v;
};

// --- PDUs ------------------------------------------------------------------ //

// GetRequest / GetNextRequest / Response / SetRequest / InformRequest /
// SNMPv2-Trap / Report (RFC 3416 §3).
struct pdu {
    std::int32_t request_id{};   // Integer32, may be negative
    std::int32_t error_status{}; // RFC 3416 §3: 0..18 (v1: 0..5, RFC 1157 §4.1.1)
    std::int32_t error_index{};
    std::vector<var_bind> bindings;
};

// GetBulkRequest (RFC 3416 §4.2.3) — positionally identical to pdu, but the
// second and third INTEGERs mean non-repeaters / max-repetitions.
struct bulk_pdu {
    std::int32_t request_id{};
    std::int32_t non_repeaters{};
    std::int32_t max_repetitions{};
    std::vector<var_bind> bindings;
};

// SNMPv1 Trap-PDU (RFC 1157 §4.1.6). agent-addr is NetworkAddress, a
// single-alternative CHOICE { internet IpAddress } — encoded as IpAddress.
struct trap_pdu {
    asn1::oid enterprise;
    ip_address agent_addr;
    std::int32_t generic_trap{}; // 0..6 (RFC 1157 §4.1.6)
    std::int32_t specific_trap{};
    time_ticks time_stamp{};
    std::vector<var_bind> bindings;
};

// PDU CHOICE. Tag numbers are the protocol's context-class tags; which
// members are legal depends on the message version (validate() in the public
// layer): Trap-PDU [4] is v1-only; GetBulk [5], Inform [6], SNMPv2-Trap [7]
// and Report [8] are v2c+.
using pdus = std::variant<asn1::implicit<0, pdu>,      // GetRequest
                          asn1::implicit<1, pdu>,      // GetNextRequest
                          asn1::implicit<2, pdu>,      // Response
                          asn1::implicit<3, pdu>,      // SetRequest
                          asn1::implicit<4, trap_pdu>, // Trap-PDU (v1)
                          asn1::implicit<5, bulk_pdu>, // GetBulkRequest
                          asn1::implicit<6, pdu>,      // InformRequest
                          asn1::implicit<7, pdu>,      // SNMPv2-Trap
                          asn1::implicit<8, pdu>>;     // Report

// --- Message (RFC 1157 §4.1.1 / RFC 1901) ----------------------------------//

struct message {
    std::int32_t version{}; // 0 = v1 (RFC 1157), 1 = v2c (RFC 1901)
    asn1::bytes community;
    pdus data;
};

inline constexpr std::int32_t version_1 = 0;
inline constexpr std::int32_t version_2c = 1;

// --- codec entry points ------------------------------------------------------//

// Zero-copy decode: the result's asn1::bytes fields view `datagram`.
//
// LIFETIME: the buffer behind `datagram` must outlive every access to the
// returned message (or call to_owned() first). The classic trap is decoding
// from a TEMPORARY — e.g. decode(view(someFunctionReturningQByteArray())) —
// which compiles fine and leaves every view dangling once the temporary is
// destroyed at the end of the statement. Bind the buffer to a named local
// whose scope covers the message's uses. (Public Message::decode does not
// have this hazard: it deep-copies before returning.)
inline asn1::result<message> decode(asn1::bytes_view datagram, asn1::decode_options opt = {}) {
    return asn1::ber_codec::decode<message>(datagram, opt);
}

inline asn1::result<std::vector<std::byte>> encode(const message & m) {
    return asn1::ber_codec::encode(m);
}

// --- ownership helpers --------------------------------------------------------//
//
// Detach every asn1::bytes view from the decode buffer (deep copy where needed).

inline void to_owned(value & v) {
    if (auto * b = std::get_if<asn1::bytes>(&v))
        b->to_owned();
    else if (auto * ip = std::get_if<ip_address>(&v))
        ip->value.to_owned();
    else if (auto * op = std::get_if<opaque>(&v))
        op->value.to_owned();
}

inline void to_owned(std::vector<var_bind> & bindings) {
    for (auto & vb : bindings)
        to_owned(vb.v);
}

inline void to_owned(message & m) {
    m.community.to_owned();
    std::visit(
        [](auto & tagged) {
            using T = std::remove_reference_t<decltype(tagged.value)>;
            if constexpr (std::is_same_v<T, trap_pdu>)
                tagged.value.agent_addr.value.to_owned();
            to_owned(tagged.value.bindings);
        },
        m.data);
}

// --- small introspection helpers ----------------------------------------------//

// Context-class tag number of the PDU alternative (0..8).
inline std::uint32_t pdu_tag(const pdus & p) {
    return std::visit([](const auto & tagged) { return tagged.type_tag.number; }, p);
}

// request-id for correlation; empty for the v1 Trap-PDU, which has none.
inline std::optional<std::int32_t> request_id(const pdus & p) {
    return std::visit(
        [](const auto & tagged) -> std::optional<std::int32_t> {
            using T = std::remove_reference_t<decltype(tagged.value)>;
            if constexpr (std::is_same_v<T, trap_pdu>)
                return std::nullopt;
            else
                return tagged.value.request_id;
        },
        p);
}

} // namespace qsnmp::wire
