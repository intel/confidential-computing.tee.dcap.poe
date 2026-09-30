/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sgx_extension_parser.h"
#include "openssl_utils.h"
#include "test_data_loader.h"

#include <openssl/pem.h>

#include <gtest/gtest.h>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::shared {

namespace {

// The three quote fixtures each embed a leaf PCK certificate as PEM text,
// preceded by a small binary framing header. This pulls just the PEM span out
// (by locating the well-known BEGIN/END markers) and parses it via OpenSSL,
// independent of quote_parser/certification_parser.
X509Ptr load_leaf_cert(const std::string& fixture_name) {
    const std::vector<std::byte> raw = test::load_test_data(fixture_name);
    const auto* data                 = reinterpret_cast<const char*>(raw.data());
    const std::string_view text(data, raw.size());

    static constexpr std::string_view BEGIN = "-----BEGIN CERTIFICATE-----";
    static constexpr std::string_view END   = "-----END CERTIFICATE-----";

    const auto begin_pos = text.find(BEGIN);
    const auto end_pos   = text.find(END, begin_pos);
    if (begin_pos == std::string_view::npos || end_pos == std::string_view::npos) {
        ADD_FAILURE() << "No PEM certificate found in fixture " << fixture_name;
        return nullptr;
    }
    const auto pem_len         = end_pos + END.size() - begin_pos;
    const std::string_view pem = text.substr(begin_pos, pem_len);

    BIOPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
    if (!bio) {
        ADD_FAILURE() << "Failed to create memory BIO for PEM certificate in fixture " << fixture_name;
        return nullptr;
    }

    X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
    if (!cert) {
        ADD_FAILURE() << "Failed to parse PEM certificate in fixture " << fixture_name;
    }
    return cert;
}

}  // namespace

class SgxExtensionParserTest : public ::testing::Test {
protected:
    // All three quote fixtures embed the same self-signed PCK leaf cert (see
    // poe-shared/test/data), so every field below is expected identically
    // regardless of which fixture the cert is pulled from.
    static constexpr std::string_view EXPECTED_PLATFORM_INSTANCE_ID = "0102030405060708090A0B0C0D0E0F10";
    static constexpr std::string_view EXPECTED_FMSPC                = "AABBCC112233";
    static constexpr std::string_view EXPECTED_PCE_ID               = "CD12";
    static constexpr std::string_view EXPECTED_SGX_TYPE             = "Standard";
    static constexpr std::string_view EXPECTED_CPU_SVN              = "AABBCCDDEEFF001122334455667788FF";
    static constexpr std::uint16_t EXPECTED_PCE_SVN                 = 5;

    static void expect_fields(const SgxExtensions& out) {
        EXPECT_EQ(out.platformInstanceId, EXPECTED_PLATFORM_INSTANCE_ID);
        EXPECT_EQ(out.fmspc, EXPECTED_FMSPC);
        EXPECT_EQ(out.pceId, EXPECTED_PCE_ID);
        EXPECT_EQ(out.sgxType, EXPECTED_SGX_TYPE);
        EXPECT_EQ(out.cpuSvn, EXPECTED_CPU_SVN);
        EXPECT_EQ(out.pceSvn, EXPECTED_PCE_SVN);
    }
};

TEST_F(SgxExtensionParserTest, NullCertThrowsAbsentException) {
    EXPECT_THROW({ (void)parse_sgx_extensions(nullptr); }, SgxExtensionAbsentException);
}

TEST_F(SgxExtensionParserTest, CertificateWithoutSgxExtensionThrowsAbsentException) {
    X509Ptr cert = load_leaf_cert("quote.no_sgx_extension.dat");
    ASSERT_TRUE(cert);

    EXPECT_THROW({ (void)parse_sgx_extensions(cert.get()); }, SgxExtensionAbsentException);
}

TEST_F(SgxExtensionParserTest, CertificateWithMalformedPiidThrowsMalformedException) {
    X509Ptr cert = load_leaf_cert("quote.malformed_sgx_extension.dat");
    ASSERT_TRUE(cert);

    EXPECT_THROW({ (void)parse_sgx_extensions(cert.get()); }, SgxExtensionMalformedException);
}

TEST_F(SgxExtensionParserTest, SgxV3LeafCert_FieldsMatchExpectedValues) {
    X509Ptr cert = load_leaf_cert("quote.sgx_v3.dat");
    ASSERT_TRUE(cert);

    SgxExtensions out;
    EXPECT_NO_THROW({ out = parse_sgx_extensions(cert.get()); });
    expect_fields(out);
}

TEST_F(SgxExtensionParserTest, TdxV4LeafCert_FieldsMatchExpectedValues) {
    X509Ptr cert = load_leaf_cert("quote.tdx_v4.dat");
    ASSERT_TRUE(cert);

    SgxExtensions out;
    EXPECT_NO_THROW({ out = parse_sgx_extensions(cert.get()); });
    expect_fields(out);
}

TEST_F(SgxExtensionParserTest, TdxV5LeafCert_FieldsMatchExpectedValues) {
    X509Ptr cert = load_leaf_cert("quote.tdx_v5.dat");
    ASSERT_TRUE(cert);

    SgxExtensions out;
    EXPECT_NO_THROW({ out = parse_sgx_extensions(cert.get()); });
    expect_fields(out);
}

}  // namespace intel::dcap::poe::shared
