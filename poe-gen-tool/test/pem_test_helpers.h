/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

// Shared OpenSSL / PEM helpers for unit tests that need to materialise
// real EC keys and X.509 certificates on disk. Header-only, inline.

#pragma once

#include "cose_utils.h"
#include "openssl_utils.h"  // sha384_of_spki

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#include <unistd.h>

namespace intel::dcap::poe::gen::test_helpers {

namespace shared = intel::dcap::poe::shared;
namespace fs = std::filesystem;

// Re-use the public RAII owners from cose_utils.h to avoid type-ambiguity in
// tests that pull in both namespaces via `using namespace`.
using PkeyPtr = ::intel::dcap::poe::gen::EvpPkeyPtr;
using X509Ptr = ::intel::dcap::poe::gen::X509Ptr;

// BIO is test-only; keep a local deleter for it.
template <typename T, void (*Free)(T*)>
struct OsslDel { void operator()(T* p) const noexcept { if (p) Free(p); } };
using BioPtr = std::unique_ptr<BIO, OsslDel<BIO, BIO_free_all>>;

inline PkeyPtr make_ec_key(const char* curve = "P-384") {
    PkeyPtr p{EVP_EC_gen(curve)};
    if (!p) throw std::runtime_error(std::string("EVP_EC_gen failed: ") + curve);
    return p;
}

// Build an X.509 cert.
//   subject_cn  : if set, adds CN=<value>; otherwise adds O="PoE-Test" so
//                 the subject name is never empty.
//   subject_key : public key bound to the cert (also signs when self-signed).
//   issuer_cn   : when issuer_key != nullptr, sets issuer CN. Ignored for
//                 self-signed (issuer name == subject name).
//   issuer_key  : signs the cert. nullptr => self-signed with subject_key.
//   with_ski    : when true, adds a SubjectKeyIdentifier ("hash") extension
//                 and promotes the cert to v3 so the extension is encoded.
// All string entries use MBSTRING_UTF8 to preserve non-ASCII CNs.
inline X509Ptr make_cert(const std::optional<std::string>& subject_cn,
                         EVP_PKEY*                         subject_key,
                         const std::optional<std::string>& issuer_cn = std::nullopt,
                         EVP_PKEY*                         issuer_key = nullptr,
                         bool                              with_ski   = false) {
    X509Ptr cert{X509_new()};
    if (!cert) throw std::runtime_error("X509_new failed");
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 3600);
    X509_set_pubkey(cert.get(), subject_key);

    X509_NAME* subj = X509_get_subject_name(cert.get());
    if (subject_cn) {
        X509_NAME_add_entry_by_txt(
            subj, "CN", MBSTRING_UTF8,
            reinterpret_cast<const unsigned char*>(subject_cn->c_str()),
            -1, -1, 0);
    } else {
        X509_NAME_add_entry_by_txt(
            subj, "O", MBSTRING_UTF8,
            reinterpret_cast<const unsigned char*>("PoE-Test"), -1, -1, 0);
    }

    X509Ptr issuer_name_holder;
    X509_NAME* issuer_name = subj;
    EVP_PKEY*  signing_key = subject_key;
    if (issuer_key != nullptr) {
        signing_key = issuer_key;
        issuer_name_holder.reset(X509_new());
        X509_NAME* tmp = X509_get_subject_name(issuer_name_holder.get());
        const std::string cn = issuer_cn.value_or("PoE-Test-Issuer");
        X509_NAME_add_entry_by_txt(
            tmp, "CN", MBSTRING_UTF8,
            reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1, 0);
        issuer_name = tmp;
    }
    X509_set_issuer_name(cert.get(), issuer_name);
    if (with_ski) {
        // v3 required to carry extensions.
        if (X509_set_version(cert.get(), 2) != 1) {
            throw std::runtime_error("X509_set_version(v3) failed");
        }
        // Match the project's SHA-384 SubjectKeyIdentifier (see genkey) instead
        // of OpenSSL's SHA-1 "hash" form, which is unavailable under FIPS.
        const std::vector<std::uint8_t> ski = shared::sha384_of_spki(subject_key);
        ASN1_OCTET_STRING* os = ASN1_OCTET_STRING_new();
        if (!os || ASN1_OCTET_STRING_set(os, ski.data(),
                                         static_cast<int>(ski.size())) != 1) {
            if (os) ASN1_OCTET_STRING_free(os);
            throw std::runtime_error("ASN1_OCTET_STRING_set(SKI) failed");
        }
        const int add_rc = X509_add1_ext_i2d(
            cert.get(), NID_subject_key_identifier, os, /*crit=*/0, X509V3_ADD_DEFAULT);
        ASN1_OCTET_STRING_free(os);
        if (add_rc != 1) {
            throw std::runtime_error("X509_add1_ext_i2d(SubjectKeyIdentifier) failed");
        }
    }
    if (X509_sign(cert.get(), signing_key, EVP_sha384()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }
    return cert;
}

inline void write_pubkey_pem(EVP_PKEY* pkey, const fs::path& path) {
    BioPtr bio{BIO_new_file(path.c_str(), "w")};
    if (!bio) throw std::runtime_error("BIO_new_file failed: " + path.string());
    if (PEM_write_bio_PUBKEY(bio.get(), pkey) != 1) {
        throw std::runtime_error("PEM_write_bio_PUBKEY failed: " + path.string());
    }
}

inline void write_privkey_pem(EVP_PKEY* pkey, const fs::path& path) {
    BioPtr bio{BIO_new_file(path.c_str(), "w")};
    if (!bio) throw std::runtime_error("BIO_new_file failed: " + path.string());
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        throw std::runtime_error("PEM_write_bio_PrivateKey failed: " + path.string());
    }
    bio.reset();
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write,
                    fs::perm_options::replace);
}

// Truncating write — single cert PEM file.
inline void write_cert_pem(X509* cert, const fs::path& path) {
    BioPtr bio{BIO_new_file(path.c_str(), "w")};
    if (!bio) throw std::runtime_error("BIO_new_file failed: " + path.string());
    if (PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw std::runtime_error("PEM_write_bio_X509 failed: " + path.string());
    }
}

// Appending write — for building multi-cert bundles in order.
inline void append_cert_pem(const fs::path& path, X509* cert) {
    BioPtr bio{BIO_new_file(path.c_str(), "a")};
    if (!bio) throw std::runtime_error("BIO_new_file failed: " + path.string());
    if (PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw std::runtime_error("PEM_write_bio_X509 failed: " + path.string());
    }
}

// DER-encode an X.509 cert into a byte vector — for byte-equality
// assertions against entries in CertChain::der.
inline std::vector<uint8_t> cert_to_der(X509* cert) {
    unsigned char* p = nullptr;
    const int len = i2d_X509(cert, &p);
    if (len <= 0 || p == nullptr) {
        throw std::runtime_error("i2d_X509 failed");
    }
    std::vector<uint8_t> out(p, p + len);
    OPENSSL_free(p);
    return out;
}

// Unique per-process, per-call directory under the system temp dir.
inline fs::path make_tmp_dir(const std::string& prefix) {
    static std::atomic<int> counter{0};
    const auto dir = fs::temp_directory_path() /
        (prefix + "_" + std::to_string(::getpid()) + "_" +
         std::to_string(counter.fetch_add(1)));
    fs::create_directories(dir);
    return dir;
}

// A properly-linked leaf<-root chain written to disk as a PEM bundle
// (leaf first, root second) so it round-trips through load_cert_chain_pem.
struct ChainBundle {
    PkeyPtr              leaf_key;
    std::vector<uint8_t> leaf_der;
    std::vector<uint8_t> root_der;
};

inline ChainBundle write_chain_pem(const fs::path&    path,
                                   const std::string& leaf_cn = "PoE Leaf") {
    auto root_key = make_ec_key("P-384");
    auto root     = make_cert("PoE Root", root_key.get());
    auto leaf_key = make_ec_key("P-384");
    auto leaf     = make_cert(leaf_cn, leaf_key.get(), "PoE Root", root_key.get());
    write_cert_pem(leaf.get(), path);
    append_cert_pem(path, root.get());
    return ChainBundle{std::move(leaf_key), cert_to_der(leaf.get()), cert_to_der(root.get())};
}

}  // namespace intel::dcap::poe::gen::test_helpers
