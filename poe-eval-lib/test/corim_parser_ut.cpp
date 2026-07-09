/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_corim_parser.h"
#include "test_vectors.h"

#include <gtest/gtest.h>

using namespace intel::dcap::poe;
using namespace intel::dcap::poe::eval_lib;

// ─── Test fixture ─────────────────────────────────────────────────────────────

class CorimParserTest : public ::testing::Test {
protected:
    CorimParser parser{};

    std::vector<std::byte> empty_bytes{};
    std::vector<std::byte> truncated_bytes{std::byte{0xD2}, std::byte{0x84}};  // partial COSE_Sign1
    const std::vector<std::byte>& well_formed_corim_bytes = test::WELL_FORMED_CORIM;
    // CORIM_MATCHING_PIID is built without an x5chain (include_x5chain=False by
    // default in gen_test_vectors.py) so it exercises the no-x5chain code path.
    const std::vector<std::byte>& corim_missing_x5chain_bytes = test::CORIM_MATCHING_PIID;
    const std::vector<std::byte>& corim_missing_piid_bytes    = test::CORIM_NO_PIID;
};

// ─── Tests ────────────────────────────────────────────────────────────────────

TEST_F(CorimParserTest, EmptyInputReturnsInvalidArgument) {
    CorimData out{};
    const auto status = parser.parse(std::span<std::byte>{empty_bytes}, out);
    EXPECT_EQ(status, PoeStatus::ERROR_INVALID_ARGUMENT);
}

TEST_F(CorimParserTest, TruncatedInputReturnsParseFailed) {
    CorimData out{};
    const auto status = parser.parse(std::span{truncated_bytes}, out);
    EXPECT_EQ(status, PoeStatus::ERROR_CORIM_PARSE_FAILED);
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
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{test::CORIM_INVALID_MAJOR_VERSION}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, DifferentProfileMinorVersionSucceeds) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{test::CORIM_DIFFERENT_MINOR_VERSION}, out), PoeStatus::OK);
}

TEST_F(CorimParserTest, MalformedProfileIdentifierReturnsParseFailed) {
    CorimData out{};
    EXPECT_EQ(parser.parse(std::span{test::CORIM_INVALID_PROFILE}, out), PoeStatus::ERROR_CORIM_PARSE_FAILED);
}

TEST_F(CorimParserTest, MismatchedContentTypeReturnsParseFailed) {
    // TODO: Needs a CORIM_INVALID_CONTENT_TYPE fixture.
}
