/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <openssl/bio.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/ecdsa.h>
#include <openssl/bn.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <span>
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

// Smart pointer aliases
using BIOPtr           = std::unique_ptr<BIO, BIODeleter>;
using X509Ptr          = std::unique_ptr<X509, X509Deleter>;
using X509StackPtr     = std::unique_ptr<STACK_OF(X509), X509StackDeleter>;
using EVPMDCtxPtr      = std::unique_ptr<EVP_MD_CTX, EVPMDCtxDeleter>;
using ECDSASigPtr      = std::unique_ptr<ECDSA_SIG, ECDSASigDeleter>;
using X509StorePtr     = std::unique_ptr<X509_STORE, X509StoreDeleter>;
using X509StoreCtxPtr  = std::unique_ptr<X509_STORE_CTX, X509StoreCtxDeleter>;
using BIGNUMPtr        = std::unique_ptr<BIGNUM, BIGNUMDeleter>;
using ASN1ObjectPtr    = std::unique_ptr<ASN1_OBJECT, ASN1ObjDeleter>;
using ASN1TypeStackPtr = std::unique_ptr<STACK_OF(ASN1_TYPE), ASN1StackDeleter>;
using EVPKeyPtr        = std::unique_ptr<EVP_PKEY, EVPKeyDeleter>;

/**
 * Extract a field from an X.509 subject/issuer name by NID and return it as
 * UTF-8.
 *
 * Returns std::nullopt if `name` is null, the NID is not present, or the
 * conversion fails.
 */
[[nodiscard]] std::optional<std::string> extract_x509_name_field(const X509_NAME* name, int nid);

/**
 * Extract the leaf certificate's subject commonName (NID_commonName) from an
 * x5chain, where `x5chain[0]` is the leaf (per RFC 9360 conventions).
 *
 * Returns std::nullopt if the leaf certificate parses successfully but the
 * commonName is not present in its subject.
 *
 * Throws std::runtime_error if `x5chain` is empty or the leaf entry fails to
 * parse as DER-encoded X.509 - there is no usable leaf certificate to
 * inspect in either case, which is a data-integrity problem rather than a
 * benign display gap.
 */
[[nodiscard]] std::optional<std::string> extract_leaf_cn(const std::vector<std::vector<std::byte>>& x5chain);

/**
 * Extract the one-line subject name of each certificate in an x5chain, in
 * chain order.
 *
 * Each element is std::nullopt if the corresponding DER entry fails to parse
 * as X.509. The returned vector always has the same size as `x5chain`.
 */
[[nodiscard]] std::vector<std::optional<std::string>>
extract_subjects(const std::vector<std::vector<std::byte>>& x5chain);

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
