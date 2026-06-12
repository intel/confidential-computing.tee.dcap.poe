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

#include <array>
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

// Hash size for SHA-384: 48 bytes. Hard-coded because EVP_Q_digest below
// requests "SHA384" by name, so this is a contract of the algorithm, not of
// OpenSSL internals.
constexpr size_t kSha384DigestLen = 48;

std::vector<uint8_t> compute_spki_sha384(EVP_PKEY* pkey, const std::string& path) {
    const int spki_len = i2d_PUBKEY(pkey, nullptr);
    if (spki_len <= 0) {
        throw_with_path("failed to serialize SubjectPublicKeyInfo from", path);
    }
    std::vector<uint8_t> spki(static_cast<size_t>(spki_len));
    uint8_t* p = spki.data();
    if (i2d_PUBKEY(pkey, &p) != spki_len) {
        throw_with_path("SubjectPublicKeyInfo serialization mismatch for", path);
    }

    std::array<uint8_t, kSha384DigestLen> digest{};
    size_t digest_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr,
                     spki.data(), spki.size(),
                     digest.data(), &digest_len) != 1
        || digest_len != kSha384DigestLen) {
        throw_with_path("SHA-384 digest failed for SPKI of", path);
    }
    return std::vector<uint8_t>(digest.begin(), digest.end());
}

std::optional<std::string> extract_common_name(X509* cert) {
    return extract_x509_name_field(X509_get_subject_name(cert), NID_commonName);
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
