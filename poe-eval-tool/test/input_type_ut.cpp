/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/input_type.h"

#include "test_vectors.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <vector>

namespace intel::dcap::poe::eval {

TEST(InputTypeTest, QuoteHappyPathUsesRealQuoteData) {
    const auto detected = detect_input_type(test::SGX_V3_QUOTE);
    ASSERT_TRUE(detected.has_value());
    EXPECT_EQ(*detected, InputType::kQuote);
}

TEST(InputTypeTest, CorimHappyPathUsesRealCorimData) {
    const auto detected = detect_input_type(test::WELL_FORMED_CORIM_SIGNED);
    ASSERT_TRUE(detected.has_value());
    EXPECT_EQ(*detected, InputType::kCorim);
}

TEST(InputTypeTest, EmptyBytesReturnNone) {
    const std::vector<std::byte> bytes{};

    EXPECT_FALSE(detect_input_type(bytes).has_value());
}

TEST(InputTypeTest, SingleByteCborCollidingWithQuoteVersionIsQuote) {
    const std::vector<std::byte> bytes{std::byte{0x03}, std::byte{0x00}};

    const auto detected = detect_input_type(bytes);
    ASSERT_TRUE(detected.has_value());
    EXPECT_EQ(*detected, InputType::kQuote);
}

TEST(InputTypeTest, OutOfRangeQuoteVersionIsUndetected) {
    const std::vector<std::byte> bytes{std::byte{0x06}, std::byte{0x00}};

    EXPECT_FALSE(detect_input_type(bytes).has_value());
}

}  // namespace intel::dcap::poe::eval
