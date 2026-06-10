// qsnmp/crypto.hpp — SNMPv3 privacy availability probes (task #6 skeleton).
//
// USM *authentication* uses Qt crypto and is always available; *privacy*
// (CBC-DES per RFC 3414 §8, CFB128-AES-128 per RFC 3826) needs OpenSSL EVP
// and is compiled in only when CMake found OpenSSL (QSNMP_WITH_PRIVACY,
// definition QSNMP_HAS_PRIVACY). These probes answer, at runtime and with an
// actionable message, whether each cipher can actually be fetched — which
// for single DES is a real question: OpenSSL 3.x ships DES-CBC in the
// optional *legacy* provider, absent on hardened systems.
//
// qsnmp keeps its own OSSL_LIB_CTX so loading the legacy provider never
// changes cipher availability inside the host application's default context.
#pragma once

#include <QtCore/QString>

#if defined(QSNMP_HAS_PRIVACY)
#include <openssl/evp.h>
#include <openssl/provider.h>
#endif

namespace qsnmp::crypto {

// True when qsnmp was built with OpenSSL privacy support.
inline constexpr bool privacyCompiled =
#if defined(QSNMP_HAS_PRIVACY)
    true;
#else
    false;
#endif

struct CipherStatus {
    bool available = false;
    QString detail; // empty when available; actionable diagnostic otherwise

    explicit operator bool() const noexcept {
        return available;
    }
};

#if defined(QSNMP_HAS_PRIVACY)

namespace detail {

// Library context private to qsnmp: default + legacy providers. The legacy
// load may fail (provider not installed); desCbcStatus() then explains it.
inline OSSL_LIB_CTX * libContext() {
    static OSSL_LIB_CTX * const ctx = [] {
        OSSL_LIB_CTX * c = OSSL_LIB_CTX_new();
        if (c != nullptr) {
            OSSL_PROVIDER_load(c, "default");
            OSSL_PROVIDER_load(c, "legacy");
        }
        return c;
    }();
    return ctx;
}

inline CipherStatus probeCipher(const char * name, const char * unavailableHint) {
    OSSL_LIB_CTX * ctx = libContext();
    if (ctx == nullptr)
        return {false, QStringLiteral("OpenSSL library context creation failed")};
    EVP_CIPHER * cipher = EVP_CIPHER_fetch(ctx, name, nullptr);
    if (cipher == nullptr)
        return {false, QLatin1StringView(unavailableHint)};
    EVP_CIPHER_free(cipher);
    return {true, {}};
}

} // namespace detail

// CFB128-AES-128 (RFC 3826, usmAesCfb128Protocol) — default provider.
inline CipherStatus aes128CfbStatus() {
    return detail::probeCipher("AES-128-CFB",
                               "AES-128-CFB unavailable: OpenSSL default provider failed to supply it "
                               "(broken or stripped-down OpenSSL installation?)");
}

// CBC-DES (RFC 3414 §8, usmDESPrivProtocol) — needs the legacy provider.
inline CipherStatus desCbcStatus() {
    return detail::probeCipher(
        "DES-CBC", "DES-CBC unavailable: OpenSSL 3.x ships single DES in the optional 'legacy' provider, which "
                   "could not be loaded. Install/enable the legacy provider (ossl-modules/legacy.so) to talk to "
                   "DES-only peers, or use AES-128 privacy (usmAesCfb128Protocol) — DES is obsolete and qsnmp "
                   "never selects it for new credentials.");
}

#else // !QSNMP_HAS_PRIVACY

inline CipherStatus aes128CfbStatus() {
    return {false, QStringLiteral("qsnmp was built without SNMPv3 privacy support "
                                  "(QSNMP_WITH_PRIVACY=OFF or OpenSSL >= 3.0 not found at configure time); "
                                  "only the noAuthNoPriv and authNoPriv security levels are available")};
}

inline CipherStatus desCbcStatus() {
    return aes128CfbStatus();
}

#endif

} // namespace qsnmp::crypto
