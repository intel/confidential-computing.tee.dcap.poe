/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/kid_check.h"

#include "test_data_loader.h"
#include "test_vectors.h"

#include <gtest/gtest.h>

#include <stdexcept>
#include <vector>

namespace intel::dcap::poe::eval {

TEST(KidCheckTest, MatchedKidReturnsTrueWithThumbprint) {
    const std::vector<std::byte> corim = test::load_test_data("corim_matched_kid_signed.cbor");

    const KidCheckResult result = perform_kid_check(corim);

    EXPECT_TRUE(result.matched);
    EXPECT_EQ(result.kid, result.thumbprint);
    EXPECT_EQ(result.thumbprint.size(), 48u);
}

TEST(KidCheckTest, MismatchedKidReturnsFalseWithBothValuesPopulated) {
    const KidCheckResult result = perform_kid_check(
        std::vector<std::byte>(test::WELL_FORMED_CORIM_SIGNED.begin(), test::WELL_FORMED_CORIM_SIGNED.end()));

    EXPECT_FALSE(result.matched);
    EXPECT_NE(result.kid, result.thumbprint);
    EXPECT_EQ(result.thumbprint.size(), 48u);
    EXPECT_FALSE(result.kid.empty());
}

TEST(KidCheckTest, UnparseableCorimBytesThrows) {
    const std::vector<std::byte> garbage = {std::byte{0x00}, std::byte{0x01}, std::byte{0x02}, std::byte{0xff}};

    EXPECT_THROW(perform_kid_check(garbage), std::runtime_error);
}

TEST(KidCheckTest, MissingX5ChainThrows) {
    const std::vector<std::byte> corim = test::load_test_data("corim_no_x5chain_signed.cbor");

    EXPECT_THROW(perform_kid_check(corim), std::runtime_error);
}

TEST(KidCheckTest, MalformedLeafCertificateThrows) {
    const std::vector<std::byte> corim = test::load_test_data("corim_bad_leaf_cert_signed.cbor");

    EXPECT_THROW(perform_kid_check(corim), std::runtime_error);
}

}  // namespace intel::dcap::poe::eval
