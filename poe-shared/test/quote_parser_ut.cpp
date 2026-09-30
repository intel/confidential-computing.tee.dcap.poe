/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser.h"
#include "test_data_loader.h"

#include <gtest/gtest.h>
#include <vector>
#include <span>
#include <string_view>

namespace intel::dcap::poe::shared {

class QuoteParserTest : public ::testing::Test {
protected:
    std::vector<std::byte> empty_bytes{};
    std::vector<std::byte> truncated_bytes{std::byte{0x03}, std::byte{0x00}};  // only 2-byte version

    std::string expected_piid                          = "0102030405060708090A0B0C0D0E0F10";
    const std::vector<std::byte> sgx_v3_quote_bytes    = test::load_test_data("quote.sgx_v3.dat");
    const std::vector<std::byte> tdx_v4_quote_bytes    = test::load_test_data("quote.tdx_v4.dat");
    const std::vector<std::byte> tdx_v5_quote_bytes    = test::load_test_data("quote.tdx_v5.dat");
    const std::vector<std::byte> unknown_version_bytes = test::load_test_data("quote.unknown_version.dat");

    // All three fixtures embed the same self-signed PCK leaf cert (see
    // poe-shared/test/data), so every SGX-extension field is identical across versions.
    static constexpr std::string_view EXPECTED_PCK_LEAF_SUBJECT = "POE Test PCK";
    static constexpr std::string_view EXPECTED_FMSPC            = "AABBCC112233";
    static constexpr std::string_view EXPECTED_PCE_ID           = "CD12";
    static constexpr std::string_view EXPECTED_SGX_TYPE         = "Standard";
    static constexpr std::string_view EXPECTED_CPU_SVN          = "AABBCCDDEEFF001122334455667788FF";
    static constexpr std::uint16_t EXPECTED_PCE_SVN             = 5;

    static void expect_sgx_extension_fields(const Quote& out) {
        EXPECT_EQ(out.pckLeafSubject, EXPECTED_PCK_LEAF_SUBJECT);
        EXPECT_EQ(out.fmspc, EXPECTED_FMSPC);
        EXPECT_EQ(out.pceId, EXPECTED_PCE_ID);
        EXPECT_EQ(out.sgxType, EXPECTED_SGX_TYPE);
        EXPECT_EQ(out.cpuSvn, EXPECTED_CPU_SVN);
        EXPECT_EQ(out.pceSvn, EXPECTED_PCE_SVN);
    }
};

TEST_F(QuoteParserTest, EmptyInputReturnsParseFailed) {
    EXPECT_THROW({ parse_quote(std::span{empty_bytes}); }, InvalidFormatException);
}

TEST_F(QuoteParserTest, TruncatedInputReturnsParseFailed) {
    EXPECT_THROW({ parse_quote(std::span{truncated_bytes}); }, InvalidFormatException);
}

TEST_F(QuoteParserTest, SgxV3QuoteDetectedAndPiidExtracted) {
    Quote out;
    EXPECT_NO_THROW({ out = parse_quote(std::span{sgx_v3_quote_bytes}); });
    EXPECT_EQ(out.version, QuoteVersion::kSgxV3);
    EXPECT_EQ(out.platformInstanceId, expected_piid);
    expect_sgx_extension_fields(out);
}

TEST_F(QuoteParserTest, TdxV4QuoteDetectedAndPiidExtracted) {
    Quote out;
    EXPECT_NO_THROW({ out = parse_quote(std::span{tdx_v4_quote_bytes}); });
    EXPECT_EQ(out.version, QuoteVersion::kTdxV4);
    EXPECT_EQ(out.platformInstanceId, expected_piid);
    expect_sgx_extension_fields(out);
}

TEST_F(QuoteParserTest, TdxV5QuoteDetectedAndPiidExtracted) {
    Quote out;
    EXPECT_NO_THROW({ out = parse_quote(std::span{tdx_v5_quote_bytes}); });
    EXPECT_EQ(out.version, QuoteVersion::kTdxV5);
    EXPECT_EQ(out.platformInstanceId, expected_piid);
    expect_sgx_extension_fields(out);
}

TEST_F(QuoteParserTest, UnknownVersionReturnsParseFailed) {
    EXPECT_THROW({ parse_quote(std::span{unknown_version_bytes}); }, UnsupportedQuoteVersionException);
}

}  // namespace intel::dcap::poe::shared
