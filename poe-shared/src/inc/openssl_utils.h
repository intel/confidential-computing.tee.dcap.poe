/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/x509v3.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::shared {

// Deleters
struct BIODeleter {
    void operator()(BIO* p) const noexcept {
        if (p) BIO_free(p);
    }
};
struct X509Deleter {
    void operator()(X509* p) const noexcept {
        if (p) X509_free(p);
    }
};
struct ASN1ObjDeleter {
    void operator()(ASN1_OBJECT* p) const noexcept {
        if (p) ASN1_OBJECT_free(p);
    }
};
struct ASN1StackDeleter {
    void operator()(STACK_OF(ASN1_TYPE) * p) const noexcept {
        if (p) sk_ASN1_TYPE_pop_free(p, ASN1_TYPE_free);
    }
};
struct EVPKeyDeleter {
    void operator()(EVP_PKEY* p) const noexcept {
        if (p) EVP_PKEY_free(p);
    }
};
struct X509StackDeleter {
    void operator()(STACK_OF(X509) * p) const noexcept {
        if (p) sk_X509_free(p);
    }
};
struct EVPMDCtxDeleter {
    void operator()(EVP_MD_CTX* p) const noexcept {
        if (p) EVP_MD_CTX_free(p);
    }
};
struct ECDSASigDeleter {
    void operator()(ECDSA_SIG* p) const noexcept {
        if (p) ECDSA_SIG_free(p);
    }
};
struct X509StoreDeleter {
    void operator()(X509_STORE* p) const noexcept {
        if (p) X509_STORE_free(p);
    }
};
struct X509StoreCtxDeleter {
    void operator()(X509_STORE_CTX* p) const noexcept {
        if (p) X509_STORE_CTX_free(p);
    }
};
struct BIGNUMDeleter {
    void operator()(BIGNUM* p) const noexcept {
        if (p) BN_free(p);
    }
};
struct BasicConstraintsDeleter {
    void operator()(BASIC_CONSTRAINTS* p) const noexcept {
        if (p) BASIC_CONSTRAINTS_free(p);
    }
};
struct Asn1BitStringDeleter {
    void operator()(ASN1_BIT_STRING* p) const noexcept {
        if (p) ASN1_BIT_STRING_free(p);
    }
};

// Smart pointer aliases
using BIOPtr              = std::unique_ptr<BIO, BIODeleter>;
using X509Ptr             = std::unique_ptr<X509, X509Deleter>;
using X509StackPtr        = std::unique_ptr<STACK_OF(X509), X509StackDeleter>;
using EVPMDCtxPtr         = std::unique_ptr<EVP_MD_CTX, EVPMDCtxDeleter>;
using ECDSASigPtr         = std::unique_ptr<ECDSA_SIG, ECDSASigDeleter>;
using X509StorePtr        = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using X509StoreCtxPtr     = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;
using BIGNUMPtr           = std::unique_ptr<BIGNUM, BIGNUMDeleter>;
using BasicConstraintsPtr = std::unique_ptr<BASIC_CONSTRAINTS, BasicConstraintsDeleter>;
using Asn1BitStringPtr    = std::unique_ptr<ASN1_BIT_STRING, Asn1BitStringDeleter>;
using ASN1ObjectPtr       = std::unique_ptr<ASN1_OBJECT, ASN1ObjDeleter>;
using ASN1TypeStackPtr    = std::unique_ptr<STACK_OF(ASN1_TYPE), ASN1StackDeleter>;
using EVPKeyPtr           = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;

/**
 * Decoded diagnostics drained from OpenSSL's thread-local error queue.
 *
 * `text` contains the decoded descriptions of consumed entries, separated by
 * semicolons. Entries without printable OpenSSL text are represented as
 * `unknown OpenSSL error`. `allocation_failure` is true when any consumed entry
 * has reason `ERR_R_MALLOC_FAILURE`.
 */
struct DecodedOpenSslErrors {
    std::string text;
    bool allocation_failure = false;
};

/**
 * Drain and decode all diagnostics currently queued for this thread.
 *
 * OpenSSL's error queue is thread-local and stateful. This function consumes
 * every queued entry so stale diagnostics cannot be attributed to a later
 * operation.
 */
[[nodiscard]] DecodedOpenSslErrors decode_openssl_errors();

/**
 * Parse one complete DER-encoded X.509 certificate.
 *
 * Returns null when the input is empty, malformed, too large for OpenSSL's
 * length parameter, or contains bytes after the certificate.
 */
[[nodiscard]] X509Ptr parse_x509_der(std::span<const std::byte> der);

/**
 * Read the next PEM-encoded X.509 certificate from a borrowed BIO.
 *
 * The BIO remains owned by the caller. A null result represents either an
 * end-of-input or a PEM parse failure; callers that need to distinguish those
 * cases can inspect the OpenSSL error queue.
 */
[[nodiscard]] X509Ptr read_x509_pem(BIO* bio);

/**
 * Parse one PEM-encoded X.509 certificate.
 *
 * Whitespace after the certificate is accepted; any other trailing content is
 * rejected. The returned certificate owns its OpenSSL allocation.
 */
[[nodiscard]] X509Ptr parse_x509_pem(std::string_view pem);

/**
 * Parse one or more PEM-encoded X.509 certificates.
 *
 * Only whitespace may surround or separate complete certificate blocks. Empty
 * input, non-whitespace content outside the blocks, incomplete PEM markers,
 * and malformed certificates return std::nullopt. Each block is parsed with
 * parse_x509_pem.
 */
[[nodiscard]] std::optional<std::vector<X509Ptr>> parse_x509_pem_bundle(std::string_view pem);

/**
 * Serialize an X.509 certificate as a PEM string.
 *
 * Returns std::nullopt when `cert` is null or OpenSSL cannot serialize it.
 */
[[nodiscard]] std::optional<std::string> serialize_x509_pem(const X509* cert);

/**
 * Convert an ASN.1 time to checked UTC whole seconds since the Unix epoch.
 *
 * ASN1_TIME_to_tm semantics are retained: fractional seconds are discarded.
 * Invalid dates and values outside the representable int64 range return
 * std::nullopt.
 */
[[nodiscard]] std::optional<std::int64_t> asn1_time_to_utc_seconds(const ASN1_TIME* time);

struct X509ValidityWindow {
    std::chrono::sys_seconds not_before;
    std::chrono::sys_seconds not_after;
};

/**
 * Extract an X.509 certificate's validity window.
 *
 * Returns std::nullopt when `cert` is null, either validity timestamp is
 * missing or malformed, or the validity window is reversed.
 */
[[nodiscard]] std::optional<X509ValidityWindow> extract_x509_validity_window(const X509* cert);

/**
 * Check whether `time` falls within an X.509 validity window, inclusively.
 *
 * A reversed window is invalid. The comparison retains any fractional part of
 * `time`, while validity timestamps are represented at whole-second precision.
 */
[[nodiscard]] bool is_time_within_x509_validity_window(const X509ValidityWindow& window,
                                                       std::chrono::system_clock::time_point time) noexcept;

/**
 * Return the SHA-256 digest of the DER-encoded X.509 certificate.
 *
 * Throws std::runtime_error on a null certificate or digest failure.
 */
[[nodiscard]] std::vector<std::uint8_t> sha256_of_x509(const X509* cert);

/**
 * Extract a field from an X.509 subject/issuer name by NID and return it as
 * UTF-8.
 *
 * Returns std::nullopt if `name` is null, the NID is not present, or the
 * conversion fails.
 */
[[nodiscard]] std::optional<std::string> extract_x509_name_field(const X509_NAME* name, int nid);

/**
 * SHA-384 of the DER-encoded SubjectPublicKeyInfo of `pkey`. Always 48 bytes.
 *
 * Used as:
 *   - the COSE `kid` (RFC 9360 §2) for x5chain signing identities, and
 *   - the SubjectKeyIdentifier / AuthorityKeyIdentifier value across the POE
 *     crypto suite (RFC 5280 §4.2.1.2 "other method").
 *
 * Throws std::runtime_error on serialization or digest failure.
 */
[[nodiscard]] std::vector<std::uint8_t> sha384_of_spki(EVP_PKEY* pkey);

/**
 * Check whether `pkey` is an EC key on the NIST P-384 curve.
 *
 * Returns false for null or non-EC keys, other curves, or when OpenSSL cannot
 * read the named group.
 */
[[nodiscard]] bool is_ec_p384(EVP_PKEY* pkey);

/**
 * Safely converts an ASN1_STRING (using standard opaque getters) into
 * a standard read-only byte span.
 */
[[nodiscard]] inline std::span<const std::byte> asn1_str_to_bytes(const ASN1_STRING* str) {
    if (!str) {
        return {};
    }
    return std::span<const std::byte>(reinterpret_cast<const std::byte*>(ASN1_STRING_get0_data(str)),
                                      static_cast<std::size_t>(ASN1_STRING_length(str)));
}

}  // namespace intel::dcap::poe::shared
