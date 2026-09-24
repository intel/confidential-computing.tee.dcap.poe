/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file identify_platform_owner_ut.cpp
 * @brief Unit tests for the public IdentifyPlatformOwner() API.
 *
 * Covered scenarios (per acceptance criteria):
 *   - Valid input: function succeeds and output fields are populated.
 *   - PIID mismatch: returns ERROR_PIID_MISMATCH when endorsement and quote
 *     carry different PIID values.
 *   - Invalid signature: returns ERROR_SIGNATURE_INVALID when the CoRIM
 *     signature does not match the signing certificate.
 *   - Unsupported quote version: returns ERROR_UNSUPPORTED_QUOTE_VERSION for
 *     any quote version other than SGX v3, TDX v4, and TDX v5.
 *   - Empty inputs: returns ERROR_INVALID_ARGUMENT.
 */

#include "intel_dcap_poe.hpp"
#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <vector>

using namespace intel::dcap::poe;

// ─── Test fixture ─────────────────────────────────────────────────────────────

class IdentifyPlatformOwnerTest : public ::testing::Test {
protected:
    // Pre-built fixtures loaded from poe-shared/test/data/.
    // *.signed variants carry a real ECDSA P-384 signature and a two-cert
    // (leaf→root) x5chain so that end-to-end tests exercise full crypto.
    const std::vector<std::byte> valid_corim_bytes        = test::load_test_data("corim.well_formed.signed.cbor");
    const std::vector<std::byte> valid_sgx_v3_quote_bytes = test::load_test_data("quote.sgx_v3.dat");
    const std::vector<std::byte> valid_tdx_v4_quote_bytes = test::load_test_data("quote.tdx_v4.dat");
    const std::vector<std::byte> valid_tdx_v5_quote_bytes = test::load_test_data("quote.tdx_v5.dat");
    const std::vector<std::byte> corim_with_mismatched_piid_bytes =
        test::load_test_data("corim.mismatch_piid.signed.cbor");
    const std::vector<std::byte> corim_with_invalid_sig_bytes = test::load_test_data("corim.invalid_sig.signed.cbor");
    const std::vector<std::byte> unsupported_version_quote_bytes = test::load_test_data("quote.unknown_version.dat");
};

// ─── Tests ────────────────────────────────────────────────────────────────────

TEST_F(IdentifyPlatformOwnerTest, EmptyCorimReturnsInvalidArgument) {
    PoeInput input{std::span<const std::byte>{}, std::span{valid_sgx_v3_quote_bytes}};
    PoeOutput output{};
    EXPECT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::ERROR_INVALID_ARGUMENT);
}

TEST_F(IdentifyPlatformOwnerTest, EmptyQuoteReturnsInvalidArgument) {
    PoeInput input{std::span{valid_corim_bytes}, std::span<const std::byte>{}};
    PoeOutput output{};
    EXPECT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::ERROR_INVALID_ARGUMENT);
}

TEST_F(IdentifyPlatformOwnerTest, ValidSgxV3InputSucceeds) {
    // Requires a real COSE_Sign1 CoRIM with a genuine ECDSA signature and matching x5chain.
    PoeInput input{std::span{valid_corim_bytes}, std::span{valid_sgx_v3_quote_bytes}};
    PoeOutput output{};
    ASSERT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::OK);

    EXPECT_FALSE(output.signingCertChainPem.empty());
    EXPECT_FALSE(output.ownerName.empty());
    EXPECT_FALSE(output.signerName.empty());
    EXPECT_NE(output.effectiveNotBefore, std::chrono::system_clock::time_point{});
    EXPECT_NE(output.effectiveNotAfter, std::chrono::system_clock::time_point{});
    EXPECT_NE(output.endorsementNotBefore, std::chrono::system_clock::time_point{});
    EXPECT_NE(output.endorsementNotAfter, std::chrono::system_clock::time_point{});
    EXPECT_LT(output.endorsementNotBefore, output.endorsementNotAfter);
    EXPECT_LT(output.effectiveNotBefore, output.effectiveNotAfter);
}

TEST_F(IdentifyPlatformOwnerTest, ValidTdxV4InputSucceeds) {
    PoeInput input{std::span{valid_corim_bytes}, std::span{valid_tdx_v4_quote_bytes}};
    PoeOutput output{};
    ASSERT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::OK);
}

TEST_F(IdentifyPlatformOwnerTest, ValidTdxV5InputSucceeds) {
    PoeInput input{std::span{valid_corim_bytes}, std::span{valid_tdx_v5_quote_bytes}};
    PoeOutput output{};
    ASSERT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::OK);
}

TEST_F(IdentifyPlatformOwnerTest, PiidMismatchReturnsError) {
    // Requires a real signed CoRIM; corimWithMismatchedPiidBytes carries a different PIID.
    PoeInput input{std::span{corim_with_mismatched_piid_bytes}, std::span{valid_sgx_v3_quote_bytes}};
    PoeOutput output{};
    EXPECT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::ERROR_PIID_MISMATCH);
}

TEST_F(IdentifyPlatformOwnerTest, InvalidSignatureReturnsError) {
    PoeInput input{std::span{corim_with_invalid_sig_bytes}, std::span{valid_sgx_v3_quote_bytes}};
    PoeOutput output{};
    EXPECT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::ERROR_SIGNATURE_INVALID);
}

TEST_F(IdentifyPlatformOwnerTest, UnsupportedQuoteVersionReturnsError) {
    // unsupportedVersionQuoteBytes contains a 2-byte header with version = 1.
    // Blocked by the same real-crypto requirement as ValidSgxV3InputSucceeds.
    PoeInput input{std::span{valid_corim_bytes}, std::span{unsupported_version_quote_bytes}};
    PoeOutput output{};
    EXPECT_EQ(IdentifyPlatformOwner(input, output), PoeStatus::ERROR_UNSUPPORTED_QUOTE_VERSION);
}
