/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::shared {

TEST(StringAsBytesTest, EmptyInputReturnsEmptyView) {
    EXPECT_TRUE(string_as_bytes(std::string_view{}).empty());
}

TEST(StringAsBytesTest, PreservesEmbeddedNulsAndAllByteValues) {
    std::string value(256, '\0');
    for (std::size_t index = 0; index < value.size(); ++index) {
        value[index] = static_cast<char>(index);
    }

    const auto bytes = string_as_bytes(value);

    ASSERT_EQ(bytes.size(), value.size());
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        EXPECT_EQ(bytes[index], std::byte{static_cast<unsigned char>(index)});
    }
}

TEST(StringAsBytesTest, BorrowsSourceStorage) {
    std::string value{"abc"};
    const auto bytes = string_as_bytes(value);

    ASSERT_EQ(bytes.data(), reinterpret_cast<const std::byte*>(value.data()));
    value[0] = 'z';
    EXPECT_EQ(bytes[0], std::byte{static_cast<unsigned char>('z')});
}

TEST(BytesAsStringTest, EmptyInputReturnsEmptyView) {
    EXPECT_TRUE(bytes_as_string(std::span<const std::byte>{}).empty());
}

TEST(BytesAsStringTest, PreservesEmbeddedNulsAndAllByteValues) {
    std::vector<std::byte> bytes(256);
    std::string expected(256, '\0');
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        bytes[index]    = std::byte{static_cast<unsigned char>(index)};
        expected[index] = static_cast<char>(index);
    }

    EXPECT_EQ(bytes_as_string(bytes), expected);
}

TEST(BytesAsStringTest, BorrowsSourceStorage) {
    std::array<std::byte, 3> bytes{
        std::byte{static_cast<unsigned char>('a')},
        std::byte{static_cast<unsigned char>('b')},
        std::byte{static_cast<unsigned char>('c')},
    };
    const auto value = bytes_as_string(bytes);

    ASSERT_EQ(value.data(), reinterpret_cast<const char*>(bytes.data()));
    bytes[0] = std::byte{static_cast<unsigned char>('z')};
    EXPECT_EQ(value[0], 'z');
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

    EXPECT_EQ(bytes_to_hex(bytes), "000FA5FF");
    EXPECT_EQ(bytes_to_hex(bytes, false), "000fa5ff");
}

}  // namespace intel::dcap::poe::shared
