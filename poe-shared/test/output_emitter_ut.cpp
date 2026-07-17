/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "output_emitter.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <iostream>
#include <optional>
#include <string>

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

    EXPECT_NE(out.find("My Header:\n"), std::string::npos);
    EXPECT_NE(out.find("  status:                ok\n"), std::string::npos);
    EXPECT_NE(out.find("  values:\n"), std::string::npos);
    EXPECT_NE(out.find("    - 1\n"), std::string::npos);
    EXPECT_NE(out.find("    - 2\n"), std::string::npos);
    EXPECT_NE(out.find("    - 3\n"), std::string::npos);
    EXPECT_NE(out.find("  nested:\n"), std::string::npos);
    EXPECT_NE(out.find("    key:                 value\n"), std::string::npos);
}

TEST(OutputEmitterTest, EmitsHumanReadableOutputToRequestedStream) {
    nlohmann::ordered_json data = {{"status", "error"}};

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    shared::emit_output_human_readable("My Header", data, std::nullopt, std::cerr);
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("My Header:"), std::string::npos);
    EXPECT_NE(err.find("status:"), std::string::npos);
    EXPECT_NE(err.find("error"), std::string::npos);
}

TEST(OutputEmitterTest, EmitsHumanReadableOutputToStdoutByDefault) {
    nlohmann::ordered_json data = {{"status", "ok"}};

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    shared::emit_output_human_readable("My Header", data);
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_TRUE(err.empty());
    EXPECT_NE(out.find("My Header:"), std::string::npos);
}
