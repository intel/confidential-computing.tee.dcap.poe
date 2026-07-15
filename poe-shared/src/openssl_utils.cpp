/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_utils.h"

#include <openssl/x509.h>
#include <openssl/asn1.h>
#include <openssl/obj_mac.h>

namespace intel::dcap::poe::shared {

std::optional<std::string> extract_x509_name_field(const X509_NAME* name, const int nid) {
    if (name == nullptr) {
        return std::nullopt;
    }

    const int index = X509_NAME_get_index_by_NID(const_cast<X509_NAME*>(name), nid, -1);
    if (index < 0) {
        return std::nullopt;
    }

    const X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
    if (entry == nullptr) {
        return std::nullopt;
    }

    const ASN1_STRING* asn1_str = X509_NAME_ENTRY_get_data(entry);
    if (asn1_str == nullptr) {
        return std::nullopt;
    }

    unsigned char* utf8_buf = nullptr;
    const int utf8_len      = ASN1_STRING_to_UTF8(&utf8_buf, asn1_str);
    if (utf8_len < 0 || utf8_buf == nullptr) {
        return std::nullopt;
    }

    std::string result(reinterpret_cast<char*>(utf8_buf), static_cast<std::size_t>(utf8_len));
    OPENSSL_free(utf8_buf);

    return result;
}

std::optional<std::string> extract_leaf_cn(const std::vector<std::vector<std::byte>>& x5chain) {
    if (x5chain.empty()) {
        throw std::runtime_error("extract_leaf_cn: x5chain has no leaf certificate to inspect");
    }

    const auto& leaf_der_bytes = x5chain[0];
    if (leaf_der_bytes.empty()) {
        throw std::runtime_error("extract_leaf_cn: leaf certificate entry is empty");
    }

    const auto* p = reinterpret_cast<const unsigned char*>(leaf_der_bytes.data());
    X509Ptr leaf_der_ptr(d2i_X509(nullptr, &p, static_cast<long>(leaf_der_bytes.size())));
    if (!leaf_der_ptr) {
        throw std::runtime_error("extract_leaf_cn: leaf certificate failed to parse as DER-encoded X.509");
    }

    X509_NAME* subj = X509_get_subject_name(leaf_der_ptr.get());
    return extract_x509_name_field(subj, NID_commonName);
}

std::vector<std::optional<std::string>> extract_subjects(const std::vector<std::vector<std::byte>>& x5chain) {
    std::vector<std::optional<std::string>> subjects;

    for (const auto& der_bytes : x5chain) {
        if (der_bytes.empty()) {
            subjects.emplace_back();
            continue;
        }

        const unsigned char* p = reinterpret_cast<const unsigned char*>(der_bytes.data());
        X509Ptr der_ptr(d2i_X509(nullptr, &p, static_cast<long>(der_bytes.size())));
        if (!der_ptr) {
            subjects.emplace_back();
            continue;
        }

        BIOPtr bio(BIO_new(BIO_s_mem()));
        if (!bio || X509_NAME_print_ex(bio.get(), X509_get_subject_name(der_ptr.get()), 0, XN_FLAG_ONELINE) <= 0) {
            subjects.emplace_back();
            continue;
        }

        char* buf          = nullptr;
        const long buf_len = BIO_get_mem_data(bio.get(), &buf);
        if (buf_len <= 0 || buf == nullptr) {
            subjects.emplace_back();
            continue;
        }
        subjects.emplace_back(std::string(buf, static_cast<std::size_t>(buf_len)));
    }

    return subjects;
}

std::vector<std::uint8_t> sha384_of_spki(EVP_PKEY* pkey) {
    if (!pkey) {
        throw std::runtime_error("sha384_of_spki: null EVP_PKEY");
    }
    constexpr std::size_t SHA384_DIGEST_BYTES = 48;

    const int spki_len = i2d_PUBKEY(pkey, nullptr);
    if (spki_len <= 0) {
        throw std::runtime_error("failed to serialize SubjectPublicKeyInfo");
    }
    std::vector<std::uint8_t> spki(static_cast<std::size_t>(spki_len));
    std::uint8_t* p = spki.data();
    if (i2d_PUBKEY(pkey, &p) != spki_len) {
        throw std::runtime_error("SubjectPublicKeyInfo serialization mismatch");
    }

    std::vector<std::uint8_t> digest(SHA384_DIGEST_BYTES);
    std::size_t out_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr, spki.data(), spki.size(), digest.data(), &out_len) != 1 ||
        out_len != SHA384_DIGEST_BYTES) {
        throw std::runtime_error("SHA-384 digest of SubjectPublicKeyInfo failed");
    }
    return digest;
}

}  // namespace intel::dcap::poe::shared
