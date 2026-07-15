/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "output_emitter.h"

#include <gtest/gtest.h>
#include <string>
#include <nlohmann/json.hpp>

namespace shared = intel::dcap::poe::shared;

TEST(OutputEmitterTest, EmitsJsonOutputCorrectly) {
    // clang-format off
    nlohmann::ordered_json data = {
        {"status", "ok"},
        {"values", {1, 2, 3}},
        {"nested", {
            {"key", "value"},
        }}
    };
    // clang-format on

    testing::internal::CaptureStdout();
    shared::emit_output_json(data);
    std::string out = testing::internal::GetCapturedStdout();

    EXPECT_NE(out.find("\"status\": \"ok\""), std::string::npos);
    EXPECT_NE(out.find("\"values\": ["), std::string::npos);
    EXPECT_NE(out.find("\"key\": \"value\""), std::string::npos);
}

TEST(OutputEmitterTest, EmitsHumanReadableOutputCorrectly) {
    // clang-format off
    nlohmann::ordered_json data = {
        {"status", "ok"},
        {"values", {1, 2, 3}},
        {"nested", {
            {"key", "value"},
        }}
    };
    // clang-format on

    testing::internal::CaptureStdout();
    shared::emit_output_human_readable("My Header", data);
    std::string out = testing::internal::GetCapturedStdout();

    EXPECT_NE(out.find("My Header:"), std::string::npos);
    EXPECT_NE(out.find("  status:                ok"), std::string::npos);
    EXPECT_NE(out.find("  values:"), std::string::npos);
    EXPECT_NE(out.find("    - 1"), std::string::npos);
    EXPECT_NE(out.find("    - 2"), std::string::npos);
    EXPECT_NE(out.find("    - 3"), std::string::npos);
    EXPECT_NE(out.find("  nested:"), std::string::npos);
    EXPECT_NE(out.find("    key:                 value"), std::string::npos);
}
