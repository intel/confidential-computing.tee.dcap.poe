/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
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

TEST(DecodeBase64Test, EmptyInputReturnsEmptyVector) {
    const auto decoded = decode_base64("");
    ASSERT_TRUE(decoded.has_value());
    EXPECT_TRUE(decoded->empty());
}

TEST(DecodeBase64Test, DecodesPaddedStandardAlphabet) {
    const auto one_byte = decode_base64("TQ==");
    ASSERT_TRUE(one_byte.has_value());
    EXPECT_EQ(*one_byte, (std::vector<std::byte>{std::byte{'M'}}));

    const auto two_bytes = decode_base64("TWE=");
    ASSERT_TRUE(two_bytes.has_value());
    EXPECT_EQ(*two_bytes, (std::vector<std::byte>{std::byte{'M'}, std::byte{'a'}}));

    const auto three_bytes = decode_base64("TWFu");
    ASSERT_TRUE(three_bytes.has_value());
    EXPECT_EQ(*three_bytes, (std::vector<std::byte>{std::byte{'M'}, std::byte{'a'}, std::byte{'n'}}));

    const auto hello = decode_base64("SGVsbG8=");
    ASSERT_TRUE(hello.has_value());
    EXPECT_EQ(*hello, (std::vector<std::byte>{std::byte{'H'}, std::byte{'e'}, std::byte{'l'}, std::byte{'l'}, std::byte{'o'}}));
}

TEST(DecodeBase64Test, RejectsNonCanonicalInput) {
    constexpr std::array<std::string_view, 11> invalid{
        "TQ", "TQ=", "TQ===", "TQ==TQ==", "TQ\n==", "TQ-=", "TQ_=", "Zh==", "Zm9=", "T=Q=", "TQ=A",
    };

    for (const auto value : invalid) {
        EXPECT_FALSE(decode_base64(value).has_value()) << value;
    }
}

TEST(DecodeHexTest, DecodesMixedCaseInput) {
    const auto decoded = decode_hex("00aBfF");

    ASSERT_TRUE(decoded.has_value());
    EXPECT_EQ(*decoded, (std::vector<std::byte>{std::byte{0x00}, std::byte{0xAB}, std::byte{0xFF}}));
}

TEST(DecodeHexTest, AcceptsEmptyInput) {
    const auto decoded = decode_hex("");

    ASSERT_TRUE(decoded.has_value());
    EXPECT_TRUE(decoded->empty());
}

TEST(DecodeHexTest, RejectsOddLengthAndInvalidInput) {
    constexpr std::array<std::string_view, 4> invalid{"0", "000", "gg", "00 "};

    for (const auto value : invalid) {
        EXPECT_FALSE(decode_hex(value).has_value()) << value;
    }
}

TEST(ToUint8BytesTest, ConvertsAllByteValues) {
    const std::vector<std::byte> bytes{
        std::byte{0x00},
        std::byte{0x0F},
        std::byte{0xA5},
        std::byte{0xFF},
    };

    EXPECT_EQ(to_uint8_bytes(bytes), (std::vector<std::uint8_t>{0x00, 0x0F, 0xA5, 0xFF}));
}

}  // namespace intel::dcap::poe::shared
