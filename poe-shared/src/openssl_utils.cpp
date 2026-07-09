/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_utils.h"

#include <openssl/x509.h>
#include <openssl/asn1.h>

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
