/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utility.h"

#include <vector>
#include <openssl/asn1.h>
#include <openssl/x509.h>

#include <gtest/gtest.h>

namespace eval_lib = intel::dcap::poe::eval_lib;

// ----- bytesToPiid -----
TEST(BytesToPiidTest, AllZeroesProducesZeros) {
    std::vector<std::byte> piid_bytes(16, std::byte{0x00});

    std::string piid = eval_lib::bytes_to_piid(std::span(piid_bytes));

    EXPECT_EQ(piid, "00000000000000000000000000000000");
}

TEST(BytesToPiidTest, SequentialBytesFormatsCorrectly) {
    std::vector<std::byte> piid_bytes;
    piid_bytes.resize(16);
    for (std::size_t i = 0; i < 16; ++i) {
        piid_bytes[i] = static_cast<std::byte>(i + 1);
    }

    std::string piid = eval_lib::bytes_to_piid(std::span(piid_bytes));

    EXPECT_EQ(piid, "0102030405060708090a0b0c0d0e0f10");
}

TEST(BytesToPiidTest, MaxByteValueProducesFF) {
    std::vector<std::byte> piid_bytes(16, std::byte{0xFF});

    std::string piid = eval_lib::bytes_to_piid(std::span(piid_bytes));

    EXPECT_EQ(piid, "ffffffffffffffffffffffffffffffff");
}

// ----- asn1TimeToTimePoint -----
TEST(Asn1TimeToTimePointTest, ValidUtcStringParsesCorrectly) {
    ASN1_TIME* asn1_time = ASN1_TIME_new();
    ASSERT_NE(asn1_time, nullptr);

    // Set to 2026-06-12 11:51:55 UTC
    ASSERT_EQ(ASN1_TIME_set_string(asn1_time, "20260612115155Z"), 1);

    auto tp = eval_lib::asn1_time_to_time_point(asn1_time);
    ASN1_TIME_free(asn1_time);

    using namespace std::chrono_literals;
    auto expected_tp = std::chrono::sys_days{std::chrono::year{2026} / std::chrono::June / 12} + 11h + 51min + 55s;
    EXPECT_EQ(tp, expected_tp);
}

TEST(Asn1TimeToTimePointTest, NullInputReturnsEpoch) {
    auto tp = eval_lib::asn1_time_to_time_point(nullptr);
    EXPECT_EQ(tp, std::chrono::system_clock::time_point{});
}

TEST(Asn1TimeToTimePointTest, InvalidFormatReturnsEpoch) {
    ASN1_TIME* asn1_time = ASN1_TIME_new();
    ASSERT_NE(asn1_time, nullptr);

    // Invalid format
    ASN1_TIME_set_string(asn1_time, "not-a-date");

    auto tp = eval_lib::asn1_time_to_time_point(asn1_time);
    ASN1_TIME_free(asn1_time);

    EXPECT_EQ(tp, std::chrono::system_clock::time_point{});
}
