/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_corim_parser.h"
#include "print/corim_emitter.h"
#include "utility.h"

#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

TEST(CorimEmitterTest, EmitsJsonAndHumanReadableVariants) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");

    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(
        parser.parse(std::span<const std::byte>(well_formed_corim_signed.data(), well_formed_corim_signed.size()), cd),
        PoeStatus::OK);

    testing::internal::CaptureStdout();
    emit_corim_json(cd);
    const std::string json_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(json_out.find("\"kind\": \"poe\""), std::string::npos);
    EXPECT_NE(json_out.find("\"kid\": \""), std::string::npos);

    testing::internal::CaptureStdout();
    emit_corim_human_readable(cd);
    const std::string text_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(text_out.find("Signed POE CoRIM:"), std::string::npos);
    EXPECT_NE(text_out.find("kid:"), std::string::npos);
    EXPECT_NE(text_out.find("leaf-CN:"), std::string::npos);
}

TEST(CorimEmitterTest, EmitsUppercaseKid) {
    // corim.matched_kid.signed.cbor carries a real multi-byte kid (unlike
    // corim.well_formed.signed.cbor's single "01" byte, which has no hex
    // letters to prove casing with).
    const std::vector<std::byte> matched_kid_corim_signed = test::load_test_data("corim.matched_kid.signed.cbor");

    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(
        parser.parse(std::span<const std::byte>(matched_kid_corim_signed.data(), matched_kid_corim_signed.size()), cd),
        PoeStatus::OK);

    testing::internal::CaptureStdout();
    emit_corim_json(cd);
    const std::string json_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(json_out.find("\"kid\": \"5A6E8963D6CE3C79B5AB40071A7BB98B1CAEB94806B8161E4345D77A96B2BC231E1B8F5015060ECBB36CC87E1D0FE7E4\""),
              std::string::npos);

    testing::internal::CaptureStdout();
    emit_corim_human_readable(cd);
    const std::string text_out = testing::internal::GetCapturedStdout();
    EXPECT_NE(text_out.find("5A6E8963D6CE3C79B5AB40071A7BB98B1CAEB94806B8161E4345D77A96B2BC231E1B8F5015060ECBB36CC87E1D0FE7E4"),
              std::string::npos);
}

TEST(CorimEmitterTest, MalformedLeafCertThrowsInsteadOfEmittingNA) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");

    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(
        parser.parse(std::span<const std::byte>(well_formed_corim_signed.data(), well_formed_corim_signed.size()), cd),
        PoeStatus::OK);

    // Corrupt the leaf certificate DER bytes so it can no longer parse as X.509 -
    // this must surface as a hard failure.
    cd.x5chain[0] = {std::byte{0x00}, std::byte{0x01}, std::byte{0x02}};

    EXPECT_THROW(emit_corim_json(cd), std::runtime_error);
    EXPECT_THROW(emit_corim_human_readable(cd), std::runtime_error);
}

}  // namespace intel::dcap::poe::eval
