/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "test_openssl_utils.h"

#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <stdexcept>

namespace intel::dcap::poe::test {

namespace {

void set_certificate_validity(X509* certificate, long not_before_offset, long not_after_offset) {
    if (!ASN1_TIME_adj(X509_getm_notBefore(certificate), TEST_CERTIFICATE_TIME, 0, not_before_offset)) {
        throw std::runtime_error("ASN1_TIME_adj notBefore failed");
    }
    if (!ASN1_TIME_adj(X509_getm_notAfter(certificate), TEST_CERTIFICATE_TIME, 0, not_after_offset)) {
        throw std::runtime_error("ASN1_TIME_adj notAfter failed");
    }
}

}  // namespace

void add_x509_extension(X509* certificate, int nid, const char* value) {
    X509V3_CTX context;
    X509V3_set_ctx_nodb(&context);
    X509V3_set_ctx(&context, certificate, certificate, nullptr, nullptr, 0);
    X509_EXTENSION* extension = X509V3_EXT_conf_nid(nullptr, &context, nid, value);
    if (!extension || X509_add_ext(certificate, extension, -1) != 1) {
        X509_EXTENSION_free(extension);
        throw std::runtime_error("X509 extension creation failed");
    }
    X509_EXTENSION_free(extension);
}

EvpPkeyPtr generate_key() {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    if (!pkey) {
        throw std::runtime_error("EVP_EC_gen failed");
    }
    return EvpPkeyPtr(pkey, EVP_PKEY_free);
}

shared::X509Ptr create_self_signed_cert(const std::string& cn, EVP_PKEY* key, bool is_ca, long not_before_offset,
                                        long not_after_offset) {
    X509* cert = X509_new();
    if (!cert) {
        throw std::runtime_error("X509_new failed");
    }
    shared::X509Ptr cert_ptr(cert, shared::X509Deleter{});
    if (X509_set_version(cert, X509_VERSION_3) != 1) {
        throw std::runtime_error("X509_set_version(v3) failed");
    }

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    set_certificate_validity(cert, not_before_offset, not_after_offset);
    X509_set_pubkey(cert, key);

    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1,
                               0);
    X509_set_issuer_name(cert, name);
    if (is_ca) {
        add_x509_extension(cert, NID_basic_constraints, "critical,CA:TRUE");
        add_x509_extension(cert, NID_key_usage, "critical,keyCertSign");
    }

    if (X509_sign(cert, key, EVP_sha256()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }

    return cert_ptr;
}

shared::X509Ptr create_signed_cert(const std::string& cn, EVP_PKEY* subject_key, X509* issuer_cert,
                                   EVP_PKEY* issuer_key, bool is_ca, long not_before_offset, long not_after_offset) {
    X509* cert = X509_new();
    if (!cert) {
        throw std::runtime_error("X509_new failed");
    }
    shared::X509Ptr cert_ptr(cert, shared::X509Deleter{});
    if (X509_set_version(cert, X509_VERSION_3) != 1) {
        throw std::runtime_error("X509_set_version(v3) failed");
    }

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    set_certificate_validity(cert, not_before_offset, not_after_offset);
    X509_set_pubkey(cert, subject_key);

    X509_NAME* subject = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subject, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1,
                               0);
    X509_set_issuer_name(cert, X509_get_subject_name(issuer_cert));
    if (is_ca) {
        add_x509_extension(cert, NID_basic_constraints, "critical,CA:TRUE");
        add_x509_extension(cert, NID_key_usage, "critical,keyCertSign");
    }

    if (X509_sign(cert, issuer_key, EVP_sha256()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }

    return cert_ptr;
}

std::vector<std::byte> cert_to_der(X509* cert) {
    unsigned char* der_buf = nullptr;
    const int der_len      = i2d_X509(cert, &der_buf);
    if (der_len <= 0 || der_buf == nullptr) {
        throw std::runtime_error("i2d_X509 failed");
    }
    std::vector<std::byte> der(reinterpret_cast<std::byte*>(der_buf), reinterpret_cast<std::byte*>(der_buf + der_len));
    OPENSSL_free(der_buf);
    return der;
}

}  // namespace intel::dcap::poe::test
