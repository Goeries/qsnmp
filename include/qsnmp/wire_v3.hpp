// qsnmp/wire_v3.hpp — SNMPv3 wire format (RFC 3412 message, RFC 3414 USM
// security parameters) as asn1 aggregates.
//
// Same 1:1 BER mapping discipline as wire.hpp: positional aggregates, plain
// integer fields (never C++ enums), zero-copy asn1::bytes on decode, no
// semantic validation (the public layer validates; this layer can emit
// arbitrary bytes for adversarial tests). NO crypto here — signing,
// verification and privacy are pure functions in qsnmp/usm.hpp.
#pragma once

#include <cstdint>
#include <variant>

#include <asn1/asn1.hpp>

#include <qsnmp/wire.hpp>

namespace qsnmp::wire {

inline constexpr std::int32_t version_3 = 3;

// RFC 3412 §6.2 HeaderData (msgGlobalData). msg_flags is OCTET STRING(1):
// bit 0 authFlag, bit 1 privFlag, bit 2 reportableFlag.
struct header_data {
    std::int32_t msg_id{};             // 0..2147483647
    std::int32_t msg_max_size{};       // 484..2147483647
    asn1::bytes msg_flags;             // exactly 1 octet (public layer validates)
    std::int32_t msg_security_model{}; // 3 = USM
};

inline constexpr std::uint8_t flag_auth = 0x01;
inline constexpr std::uint8_t flag_priv = 0x02;
inline constexpr std::uint8_t flag_reportable = 0x04;

// RFC 3412 §6.8 ScopedPDU — reuses the v1/v2c PDU CHOICE (Trap-PDU [4] is
// not legal under v3; the public layer rejects it).
struct scoped_pdu {
    asn1::bytes context_engine_id;
    asn1::bytes context_name;
    pdus data;
};

// ScopedPduData ::= CHOICE { plaintext ScopedPDU, encryptedPDU OCTET STRING }.
// SEQUENCE (universal 16) vs OCTET STRING (universal 4): distinct tags, so
// the asn1 library's compile-time CHOICE check holds.
using scoped_pdu_data = std::variant<scoped_pdu, asn1::bytes>;

// RFC 3412 §6 SNMPv3Message.
struct v3_message {
    std::int32_t msg_version{}; // 3
    header_data msg_global_data;
    asn1::bytes msg_security_parameters; // opaque OCTET STRING; USM content below
    scoped_pdu_data msg_data;
};

// RFC 3414 §2.4 UsmSecurityParameters — a complete BER document nested
// inside msg_security_parameters (encode/decode it as its own unit).
struct usm_security_parameters {
    asn1::bytes msg_authoritative_engine_id;       // 5..32 octets (0 during discovery)
    std::int32_t msg_authoritative_engine_boots{}; // 0..2147483647
    std::int32_t msg_authoritative_engine_time{};  // 0..2147483647
    asn1::bytes msg_user_name;                     // 0..32 octets
    asn1::bytes msg_authentication_parameters;     // truncated MAC; zero-filled while MAC'ing
    asn1::bytes msg_privacy_parameters;            // salt (8 octets for DES and AES)
};

// --- codec entry points (zero-copy decode, like wire::decode) -------------- //

inline asn1::result<v3_message> decode_v3(asn1::bytes_view datagram, asn1::decode_options opt = {}) {
    return asn1::ber_codec::decode<v3_message>(datagram, opt);
}

inline asn1::result<std::vector<std::byte>> encode(const v3_message & m) {
    return asn1::ber_codec::encode(m);
}

inline asn1::result<usm_security_parameters> decode_usm(asn1::bytes_view berDocument,
                                                        asn1::decode_options opt = {}) {
    return asn1::ber_codec::decode<usm_security_parameters>(berDocument, opt);
}

inline asn1::result<std::vector<std::byte>> encode(const usm_security_parameters & p) {
    return asn1::ber_codec::encode(p);
}

inline asn1::result<scoped_pdu> decode_scoped_pdu(asn1::bytes_view berDocument, asn1::decode_options opt = {}) {
    return asn1::ber_codec::decode<scoped_pdu>(berDocument, opt);
}

inline asn1::result<std::vector<std::byte>> encode(const scoped_pdu & p) {
    return asn1::ber_codec::encode(p);
}

// --- ownership helpers ------------------------------------------------------ //

inline void to_owned(scoped_pdu & s) {
    s.context_engine_id.to_owned();
    s.context_name.to_owned();
    std::visit(
        [](auto & tagged) {
            using T = std::remove_reference_t<decltype(tagged.value)>;
            if constexpr (std::is_same_v<T, trap_pdu>)
                tagged.value.agent_addr.value.to_owned();
            to_owned(tagged.value.bindings);
        },
        s.data);
}

inline void to_owned(usm_security_parameters & p) {
    p.msg_authoritative_engine_id.to_owned();
    p.msg_user_name.to_owned();
    p.msg_authentication_parameters.to_owned();
    p.msg_privacy_parameters.to_owned();
}

inline void to_owned(v3_message & m) {
    m.msg_global_data.msg_flags.to_owned();
    m.msg_security_parameters.to_owned();
    if (auto * plain = std::get_if<scoped_pdu>(&m.msg_data))
        to_owned(*plain);
    else
        std::get<asn1::bytes>(m.msg_data).to_owned();
}

} // namespace qsnmp::wire
