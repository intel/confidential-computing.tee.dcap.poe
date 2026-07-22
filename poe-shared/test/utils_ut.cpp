/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <gtest/gtest.h>

#include <array>
#include <vector>

namespace intel::dcap::poe::shared {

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

    EXPECT_EQ(bytes_to_hex(bytes), "000FA5FF");
    EXPECT_EQ(bytes_to_hex(bytes, false), "000fa5ff");
}

}  // namespace intel::dcap::poe::shared
