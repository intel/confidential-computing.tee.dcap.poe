/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <gtest/gtest.h>

#include <array>
#include <stdexcept>
#include <vector>

namespace intel::dcap::poe::shared {

TEST(ParseIsoDateTest, ValidDateOnly_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2026-02-28"));
}

TEST(ParseIsoDateTest, ValidDateTime_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2026-02-28T12:34:56Z"));
}

TEST(ParseIsoDateTest, LeapYearFeb29_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2024-02-29"));
}

TEST(ParseIsoDateTest, NonLeapYearFeb29_Throws) {
    EXPECT_THROW(parse_iso_date("2026-02-29"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Feb31_Throws) {
    EXPECT_THROW(parse_iso_date("2026-02-31"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Month13_Throws) {
    EXPECT_THROW(parse_iso_date("2026-13-01"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Month00_Throws) {
    EXPECT_THROW(parse_iso_date("2026-00-15"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Day00_Throws) {
    EXPECT_THROW(parse_iso_date("2026-01-00"), std::invalid_argument);
}

TEST(ParseIsoDateTest, AprilDay31_Throws) {
    EXPECT_THROW(parse_iso_date("2026-04-31"), std::invalid_argument);
}

TEST(ParseIsoDateTest, MalformedString_Throws) {
    EXPECT_THROW(parse_iso_date("not-a-date"), std::invalid_argument);
}

TEST(ParseIsoDateTest, TrailingGarbage_Throws) {
    EXPECT_THROW(parse_iso_date("2026-01-01garbage"), std::invalid_argument);
}

TEST(BytesToHexTest, EmptyInputReturnsEmptyString) {
    const std::array<std::byte, 0> bytes{};

    EXPECT_EQ(bytes_to_hex(bytes), "");
    EXPECT_EQ(bytes_to_hex(bytes, true), "");
}

TEST(BytesToHexTest, FormatsLowercaseAndUppercase) {
    const std::vector<std::byte> bytes{
        std::byte{0x00},
        std::byte{0x0F},
        std::byte{0xA5},
        std::byte{0xFF},
    };

    EXPECT_EQ(bytes_to_hex(bytes), "000fa5ff");
    EXPECT_EQ(bytes_to_hex(bytes, true), "000FA5FF");
}

}  // namespace intel::dcap::poe::shared
