/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_corim_parser.h"
#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <span>
#include <vector>

using namespace intel::dcap::poe;
using namespace intel::dcap::poe::eval_lib;

// ─── Test fixture ─────────────────────────────────────────────────────────────

class CorimParserTest : public ::testing::Test {
protected:
    CorimParser parser{};

    const std::vector<std::byte> empty_bytes{};
    const std::vector<std::byte> truncated_bytes{std::byte{0xD2}, std::byte{0x84}};  // partial COSE_Sign1
    const std::vector<std::byte> well_formed_corim_bytes        = test::load_test_data("corim.well_formed.cbor");
    const std::vector<std::byte> corim_missing_x5chain_bytes    = test::load_test_data("corim.no_x5chain.cbor");
    const std::vector<std::byte> corim_missing_piid_bytes       = test::load_test_data("corim.no_piid.cbor");
    const std::vector<std::byte> corim_kid_in_unprotected_bytes = test::load_test_data("corim.kid_in_unprotected.cbor");
    const std::vector<std::byte> corim_no_kid_bytes             = test::load_test_data("corim.no_kid.cbor");
    const std::vector<std::byte> corim_kid_in_both_bytes        = test::load_test_data("corim.kid_in_both.cbor");
};

// ─── Tests ────────────────────────────────────────────────────────────────────

TEST_F(CorimParserTest, EmptyInputReturnsInvalidArgument) {
    CorimData out{};
    const auto status = parser.parse(std::span{empty_bytes}, out);
    EXPECT_EQ(status, PoeStatus::ERROR_INVALID_ARGUMENT);
}

TEST_F(CorimParserTest, TruncatedInputReturnsParseFailed) {
    CorimData out{};
    const auto status = parser.parse(std::span{truncated_bytes}, out);
    EXPECT_EQ(status, PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, KidInUnprotectedHeaderSucceeds) {
    CorimData out{};
    ASSERT_EQ(parser.parse(std::span{corim_kid_in_unprotected_bytes}, out), PoeStatus::OK);
    EXPECT_EQ(out.kid, (std::vector<std::byte>{std::byte{0x01}}));
}

TEST_F(CorimParserTest, KidInNeitherHeaderReturnsParseFailed) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_no_kid_bytes}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, KidInBothHeadersReturnsParseFailed) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_kid_in_both_bytes}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, WellFormedCorimPopulatesAllFields) {
    CorimData out{};
    ASSERT_EQ(parser.parse(std::span{well_formed_corim_bytes}, out), PoeStatus::OK);

    EXPECT_EQ(out.kid, (std::vector<std::byte>{std::byte{0x01}}));
    EXPECT_FALSE(out.x5chain.empty());
    EXPECT_FALSE(out.sigStructure.empty());
    EXPECT_FALSE(out.signature.empty());
    EXPECT_FALSE(out.ownerName.empty());
    EXPECT_FALSE(out.signerName.empty());
    EXPECT_NE(out.issuedAt, std::chrono::system_clock::time_point{});
    EXPECT_NE(out.expiresAt, std::chrono::system_clock::time_point{});
    EXPECT_FALSE(out.legacyProfileEncoding);
}

TEST_F(CorimParserTest, LegacyBareStringProfileSucceedsAndIsMarked) {
    const auto corim_bytes = test::load_test_data("corim.profile.bare_string.cbor");
    CorimData out{};
    ASSERT_EQ(parser.parse(std::span{corim_bytes}, out), PoeStatus::OK);
    EXPECT_TRUE(out.legacyProfileEncoding);
}

TEST_F(CorimParserTest, MissingX5chainReturnsCertChainInvalid) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_missing_x5chain_bytes}, out), PoeStatus::ERROR_CERT_CHAIN_INVALID);
}

TEST_F(CorimParserTest, MissingPiidReturnsPiidMissingInCorim) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_missing_piid_bytes}, out), PoeStatus::ERROR_PIID_MISSING_IN_CORIM);
}

TEST_F(CorimParserTest, MismatchedProfileMajorVersionReturnsParseFailed) {
    const std::vector<std::byte> corim_invalid_major_version = test::load_test_data("corim.invalid_major_version.cbor");
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_invalid_major_version}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, DifferentProfileMinorVersionSucceeds) {
    const std::vector<std::byte> corim_different_minor_version =
        test::load_test_data("corim.different_minor_version.cbor");
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_different_minor_version}, out), PoeStatus::OK);
}

TEST_F(CorimParserTest, MalformedProfileIdentifierReturnsParseFailed) {
    const std::vector<std::byte> corim_invalid_profile = test::load_test_data("corim.invalid_profile.cbor");
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{corim_invalid_profile}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, MismatchedContentTypeReturnsParseFailed) {
    // TODO: Needs a CORIM_INVALID_CONTENT_TYPE fixture.
}
