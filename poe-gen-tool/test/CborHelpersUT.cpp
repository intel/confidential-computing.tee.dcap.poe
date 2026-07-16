/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor_helpers.h"

#include <gtest/gtest.h>

#include <array>
#include <stdexcept>

using intel::dcap::poe::gen::cbor_helpers::cbor_tstr;
using intel::dcap::poe::gen::cbor_helpers::cbor_u;
using intel::dcap::poe::gen::cbor_helpers::sha384_truncated_uuidv8;

TEST(Sha384TruncatedUuidv8, NullItem_Throws) {
    EXPECT_THROW((void)sha384_truncated_uuidv8(nullptr), std::invalid_argument);
}

TEST(Sha384TruncatedUuidv8, StampsVersionAndVariantBits) {
    auto item = cbor_tstr("PoE-test-input");
    const auto uuid = sha384_truncated_uuidv8(item.get());
    EXPECT_EQ(uuid[6] & 0xF0, 0x80);  // version 8
    EXPECT_EQ(uuid[8] & 0xC0, 0x80);  // variant 10xx
}

TEST(Sha384TruncatedUuidv8, IsDeterministic) {
    auto a = cbor_tstr("same-bytes");
    auto b = cbor_tstr("same-bytes");
    EXPECT_EQ(sha384_truncated_uuidv8(a.get()),
              sha384_truncated_uuidv8(b.get()));
}

TEST(Sha384TruncatedUuidv8, DifferentInputsDiffer) {
    auto a = cbor_tstr("input-A");
    auto b = cbor_tstr("input-B");
    EXPECT_NE(sha384_truncated_uuidv8(a.get()),
              sha384_truncated_uuidv8(b.get()));
}

TEST(Sha384TruncatedUuidv8, DifferentCborTypesDiffer) {
    // Same conceptual value but different CBOR encodings → different digests.
    auto as_tstr = cbor_tstr("42");
    auto as_uint = cbor_u(42);
    EXPECT_NE(sha384_truncated_uuidv8(as_tstr.get()),
              sha384_truncated_uuidv8(as_uint.get()));
}
