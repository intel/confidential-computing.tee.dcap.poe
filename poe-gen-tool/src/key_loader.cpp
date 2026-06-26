/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "key_loader.h"

#include "x509_utils.h"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <memory>
#include <stdexcept>

namespace intel::tools::poe {

namespace {

template <typename T, void (*Free)(T*)>
struct OsslDeleter {
    void operator()(T* p) const noexcept { if (p) Free(p); }
};

using BioPtr  = std::unique_ptr<BIO,      OsslDeleter<BIO,      BIO_free_all>>;
using PkeyPtr = std::unique_ptr<EVP_PKEY, OsslDeleter<EVP_PKEY, EVP_PKEY_free>>;
using X509Ptr = std::unique_ptr<X509,     OsslDeleter<X509,     X509_free>>;

[[noreturn]] void throw_with_path(const std::string& what, const std::string& path) {
    throw std::runtime_error("[ERROR]: " + what + " '" + path + "'");
}

// Wraps the shared sha384_of_spki helper to add file-path context to any
// failure message, matching the throw_with_path convention used elsewhere
// in this file.
std::vector<uint8_t> compute_spki_sha384(EVP_PKEY* pkey, const std::string& path) {
    try {
        return sha384_of_spki(pkey);
    } catch (const std::runtime_error& e) {
        throw_with_path(std::string(e.what()) + " for", path);
    }
}

std::optional<std::string> extract_common_name(X509* cert) {
    return extract_x509_name_field(X509_get_subject_name(cert), NID_commonName);
}

// ES384 is the only POE signature scheme, so the signer public key must be an
// EC key on curve P-384. Reject anything else here so a bad --pubkey is caught
// at generate time, mirroring assert_leaf_supports_es384 for the x5chain path.
void assert_pubkey_is_es384(EVP_PKEY* pkey, const std::string& path) {
    if (EVP_PKEY_get_base_id(pkey) != EVP_PKEY_EC) {
        throw_with_path(
            "public key is not an EC key (ES384 requires EC P-384) in", path);
    }
    char group[80] = {0};
    std::size_t gl = 0;
    if (EVP_PKEY_get_group_name(pkey, group, sizeof(group), &gl) != 1) {
        throw_with_path(
            "public key has no named curve (ES384 requires P-384) in", path);
    }
    const std::string name(group, gl);
    if (name != "P-384" && name != "secp384r1") {
        throw_with_path(
            "public key uses curve '" + name +
                "' (ES384 requires P-384) in", path);
    }
}

}  // namespace

DerivedSignerInfo derive_signer_info_from_pem(const std::string& pem_path) {
    BioPtr bio{BIO_new_file(pem_path.c_str(), "r")};
    if (!bio) {
        // OpenSSL doesn't reliably set errno here, so use a generic message.
        throw_with_path("cannot open PEM file", pem_path);
    }

    // Try a bare SubjectPublicKeyInfo first.
    PkeyPtr pkey{PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr)};
    std::optional<std::string> signer_name;

    if (!pkey) {
        // Fallback: an X.509 certificate. Rewind the BIO and clear any error
        // queue entries left by the failed PUBKEY parse so callers see a
        // clean OpenSSL error state on success.
        if (BIO_reset(bio.get()) < 0) {
            throw_with_path("BIO_reset failed for", pem_path);
        }
        ERR_clear_error();

        X509Ptr cert{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
        if (!cert) {
            throw_with_path(
                "file is neither a PEM public key nor a PEM certificate:",
                pem_path);
        }
        pkey.reset(X509_get_pubkey(cert.get()));
        if (!pkey) {
            throw_with_path(
                "failed to extract public key from certificate in", pem_path);
        }
        signer_name = extract_common_name(cert.get());
    }

    assert_pubkey_is_es384(pkey.get(), pem_path);

    return DerivedSignerInfo{
        compute_spki_sha384(pkey.get(), pem_path),
        std::move(signer_name),
    };
}

std::vector<uint8_t> compute_kid_from_cert_der(
    const std::vector<uint8_t>& cert_der, const std::string& source_path) {
    if (cert_der.empty()) {
        throw_with_path("empty DER for certificate from", source_path);
    }
    const uint8_t* p = cert_der.data();
    X509Ptr cert{d2i_X509(nullptr, &p, static_cast<long>(cert_der.size()))};
    if (!cert) {
        throw_with_path("failed to parse DER certificate from", source_path);
    }
    PkeyPtr pkey{X509_get_pubkey(cert.get())};
    if (!pkey) {
        throw_with_path("failed to extract public key from certificate in",
                        source_path);
    }
    return compute_spki_sha384(pkey.get(), source_path);
}

}  // namespace intel::tools::poe
