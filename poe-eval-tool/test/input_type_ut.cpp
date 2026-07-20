/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/input_type.h"

#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <vector>

namespace intel::dcap::poe::eval {

TEST(InputTypeTest, QuoteHappyPathUsesRealQuoteData) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");

    const auto detected = detect_input_type(sgx_v3_quote);
    ASSERT_TRUE(detected.has_value());
    EXPECT_EQ(*detected, InputType::kQuote);
}

TEST(InputTypeTest, CorimHappyPathUsesRealCorimData) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");

    const auto detected = detect_input_type(well_formed_corim_signed);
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
