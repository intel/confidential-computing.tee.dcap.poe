/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_utils.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>

#include <cstddef>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::shared {

namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

EvpPkeyPtr generate_key() {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    if (!pkey) {
        throw std::runtime_error("EVP_EC_gen failed");
    }
    return EvpPkeyPtr(pkey, EVP_PKEY_free);
}

X509Ptr create_self_signed_cert(const std::string& cn, EVP_PKEY* key) {
    X509* cert = X509_new();
    if (!cert) {
        throw std::runtime_error("X509_new failed");
    }
    X509Ptr cert_ptr(cert, X509Deleter{});

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600 * 24);
    X509_set_pubkey(cert, key);

    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>(cn.c_str()), -1, -1,
                               0);
    X509_set_issuer_name(cert, name);

    if (X509_sign(cert, key, EVP_sha256()) == 0) {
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

}  // namespace

TEST(ExtractLeafCnTest, ValidChain_ReturnsLeafCn) {
    auto key                         = generate_key();
    auto cert                        = create_self_signed_cert("leaf.example.com", key.get());
    const std::vector<std::byte> der = cert_to_der(cert.get());

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto leaf_cn                                = extract_leaf_cn(x5chain);

    ASSERT_TRUE(leaf_cn.has_value());
    EXPECT_EQ(*leaf_cn, "leaf.example.com");
}

TEST(ExtractLeafCnTest, EmptyChain_Throws) {
    const std::vector<std::vector<std::byte>> x5chain;
    EXPECT_THROW({ [[maybe_unused]] auto result = extract_leaf_cn(x5chain); }, std::runtime_error);
}

TEST(ExtractLeafCnTest, InvalidDer_Throws) {
    const std::vector<std::vector<std::byte>> x5chain = {{std::byte{0x00}, std::byte{0x01}, std::byte{0x02}}};
    EXPECT_THROW({ [[maybe_unused]] auto result = extract_leaf_cn(x5chain); }, std::runtime_error);
}

TEST(ExtractLeafCnTest, ValidCertWithNoCn_ReturnsNullopt) {
    auto key   = generate_key();
    X509* cert = X509_new();
    ASSERT_NE(cert, nullptr);
    X509Ptr cert_ptr(cert, X509Deleter{});

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600 * 24);
    X509_set_pubkey(cert, key.get());

    // Subject name with no commonName entry (an organizationName instead).
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>("no-cn-org"), -1, -1,
                               0);
    X509_set_issuer_name(cert, name);
    ASSERT_NE(X509_sign(cert, key.get(), EVP_sha256()), 0);

    const std::vector<std::byte> der                 = cert_to_der(cert);
    const std::vector<std::vector<std::byte>> x5chain = {der};

    EXPECT_FALSE(extract_leaf_cn(x5chain).has_value());
}

TEST(ExtractSubjectsTest, ValidChain_ReturnsOneLineSubjects) {
    auto key                         = generate_key();
    auto cert                        = create_self_signed_cert("subject.example.com", key.get());
    const std::vector<std::byte> der = cert_to_der(cert.get());

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto subjects                               = extract_subjects(x5chain);

    ASSERT_EQ(subjects.size(), 1U);
    ASSERT_TRUE(subjects[0].has_value());
    EXPECT_NE(subjects[0]->find("subject.example.com"), std::string::npos);
}

TEST(ExtractSubjectsTest, EmptyChain_ReturnsEmptyVector) {
    const std::vector<std::vector<std::byte>> x5chain;
    EXPECT_TRUE(extract_subjects(x5chain).empty());
}

TEST(ExtractSubjectsTest, InvalidDerAmongValid_ReturnsNulloptForInvalidEntry) {
    auto key                             = generate_key();
    auto cert                            = create_self_signed_cert("valid.example.com", key.get());
    const std::vector<std::byte> der     = cert_to_der(cert.get());
    const std::vector<std::byte> garbage = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};

    const std::vector<std::vector<std::byte>> x5chain = {der, garbage};
    const auto subjects                               = extract_subjects(x5chain);

    ASSERT_EQ(subjects.size(), 2U);
    ASSERT_TRUE(subjects[0].has_value());
    EXPECT_NE(subjects[0]->find("valid.example.com"), std::string::npos);
    EXPECT_FALSE(subjects[1].has_value());
}

}  // namespace intel::dcap::poe::shared
