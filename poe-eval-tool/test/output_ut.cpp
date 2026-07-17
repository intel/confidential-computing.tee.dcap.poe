/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/output.h"
#include "exit_code.h"

#include <gtest/gtest.h>

#include <string>

namespace intel::dcap::poe::eval {

TEST(IdOwnerOutputTest, EmitFailureHumanReadableGoesToStderrNotStdout) {
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    emit_failure_human_readable(ToolStatus::kErrorInvalidArgument, "File not found: /tmp/nope.cbor");
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("Platform Ownership Verification Failed:"), std::string::npos);
    EXPECT_NE(err.find("File not found: /tmp/nope.cbor"), std::string::npos);
}

TEST(IdOwnerOutputTest, EmitFailureJsonStaysOnStdout) {
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    emit_failure_json(ToolStatus::kErrorInvalidArgument, "File not found: /tmp/nope.cbor");
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_TRUE(err.empty());
    EXPECT_NE(out.find("\"status\": \"error\""), std::string::npos);
    EXPECT_NE(out.find("File not found: /tmp/nope.cbor"), std::string::npos);
}

TEST(IdOwnerOutputTest, EmitFailureDispatchesHumanReadableToStderr) {
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    ExitCode code   = emit_failure(/*is_json=*/false, ToolStatus::kErrorInvalidArgument, "bad input");
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("bad input"), std::string::npos);
}

TEST(IdOwnerOutputTest, EmitFailureDispatchesJsonToStdout) {
    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    ExitCode code   = emit_failure(/*is_json=*/true, ToolStatus::kErrorInvalidArgument, "bad input");
    std::string out = testing::internal::GetCapturedStdout();
    std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_TRUE(err.empty());
    EXPECT_NE(out.find("bad input"), std::string::npos);
}

}  // namespace intel::dcap::poe::eval
