/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/output.h"
#include "exit_code.h"

#include <gtest/gtest.h>

#include <chrono>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

PoeOutput make_test_output() {
    PoeOutput output{};
    output.signingCertChainPem  = "-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----\n";
    output.platformInstanceId   = "ABCDEF0123456789ABCDEF0123456789";
    output.ownerName            = "Acme Corp";
    output.signerName           = "Acme Signing Authority";
    output.endorsementNotBefore = std::chrono::system_clock::from_time_t(1700000000);
    output.endorsementNotAfter  = std::chrono::system_clock::from_time_t(1800000000);
    output.effectiveNotBefore   = std::chrono::system_clock::from_time_t(1700000000);
    output.effectiveNotAfter    = std::chrono::system_clock::from_time_t(1800000000);
    return output;
}

}  // namespace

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

TEST(IdOwnerOutputTest, EmitJsonIncludesVerificationTimestampInSuccessEnvelope) {
    const PoeOutput output = make_test_output();
    const std::chrono::system_clock::time_point verification_timestamp =
        std::chrono::system_clock::from_time_t(1750000000);

    testing::internal::CaptureStdout();
    emit_json(output, verification_timestamp, /*cert_chain_anchored=*/true, /*no_chain_out=*/true);
    std::string out = testing::internal::GetCapturedStdout();

    EXPECT_NE(out.find("\"verificationTimestamp\": \"2025-06-15T15:06:40Z\""), std::string::npos);
}

TEST(IdOwnerOutputTest, EmitHumanReadableIncludesEvaluatedAtInSuccessReport) {
    const PoeOutput output = make_test_output();
    const std::chrono::system_clock::time_point verification_timestamp =
        std::chrono::system_clock::from_time_t(1750000000);

    testing::internal::CaptureStdout();
    emit_human_readable(output, verification_timestamp, /*cert_chain_anchored=*/true, /*no_chain_out=*/true,
                        ColorScheme(shared::AnsiColourMode::kNever, /*stdout_is_tty=*/false));
    std::string out = testing::internal::GetCapturedStdout();

    EXPECT_NE(out.find("Evaluated at"), std::string::npos);
    EXPECT_NE(out.find("2025-06-15T15:06:40Z"), std::string::npos);
}

}  // namespace intel::dcap::poe::eval
