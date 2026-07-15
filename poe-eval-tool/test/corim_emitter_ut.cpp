/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_corim_parser.h"
#include "print/corim_emitter.h"
#include "utility.h"

#include "test_vectors.h"

#include <gtest/gtest.h>

#include <span>
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::eval {

TEST(CorimEmitterTest, EmitsJsonAndHumanReadableVariants) {
    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(parser.parse(std::span<const std::byte>(test::WELL_FORMED_CORIM_SIGNED.data(),
                                                      test::WELL_FORMED_CORIM_SIGNED.size()),
                           cd),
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

TEST(CorimEmitterTest, MalformedLeafCertThrowsInsteadOfEmittingNA) {
    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(parser.parse(std::span<const std::byte>(test::WELL_FORMED_CORIM_SIGNED.data(),
                                                      test::WELL_FORMED_CORIM_SIGNED.size()),
                           cd),
              PoeStatus::OK);

    // Corrupt the leaf certificate DER bytes so it can no longer parse as X.509 -
    // this must surface as a hard failure.
    cd.x5chain[0] = {std::byte{0x00}, std::byte{0x01}, std::byte{0x02}};

    EXPECT_THROW(emit_corim_json(cd), std::runtime_error);
    EXPECT_THROW(emit_corim_human_readable(cd), std::runtime_error);
}

}  // namespace intel::dcap::poe::eval
