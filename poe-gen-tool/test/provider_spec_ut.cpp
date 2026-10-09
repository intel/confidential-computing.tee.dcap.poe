/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config/provider_spec.h"

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>

namespace intel::dcap::poe::gen {

namespace {

void expect_invalid_provider(std::string_view specification, std::string_view message) {
    try {
        static_cast<void>(parse_provider_spec(specification));
        FAIL() << "Expected invalid provider specification: " << specification;
    } catch (const std::invalid_argument& error) {
        EXPECT_EQ(error.what(), message);
    }
}

}  // namespace

TEST(VerificationProviderSpecTest, FilePathPreservesRelativePayload) {
    const auto parsed = parse_provider_spec("file:inventory/../device ids");

    ASSERT_TRUE(std::holds_alternative<FileProviderSpec>(parsed));
    EXPECT_EQ(std::get<FileProviderSpec>(parsed).path, "inventory/../device ids");
}

TEST(VerificationProviderSpecTest, ScriptPathPreservesAbsolutePayload) {
    const auto parsed = parse_provider_spec("script:/opt/provider:with spaces/../runner");

    ASSERT_TRUE(std::holds_alternative<ScriptProviderSpec>(parsed));
    EXPECT_EQ(std::get<ScriptProviderSpec>(parsed).executablePath, "/opt/provider:with spaces/../runner");
}

TEST(VerificationProviderSpecTest, ResultOwnsPayload) {
    std::string specification = "file:inventory";
    const auto parsed         = parse_provider_spec(specification);

    specification.assign("file:changed");

    EXPECT_EQ(std::get<FileProviderSpec>(parsed).path, "inventory");
}

TEST(VerificationProviderSpecTest, ScriptResultOwnsPayload) {
    std::string specification = "script:/opt/provider";
    const auto parsed         = parse_provider_spec(specification);

    specification.assign("script:/opt/changed");

    EXPECT_EQ(std::get<ScriptProviderSpec>(parsed).executablePath, "/opt/provider");
}

TEST(VerificationProviderSpecTest, InvalidSyntaxIsRejected) {
    expect_invalid_provider("", "invalid trusted device-ID provider: provider scheme is missing");
    expect_invalid_provider(":path", "invalid trusted device-ID provider: provider scheme is missing");
    expect_invalid_provider("unknown:path",
                            "invalid trusted device-ID provider: unknown provider scheme 'unknown'; supported schemes: "
                            "file, script");
    expect_invalid_provider("file:", "invalid trusted device-ID provider: file path must not be empty");
    expect_invalid_provider("script:", "invalid trusted device-ID provider: script path must not be empty");
    expect_invalid_provider("script:relative/path", "invalid trusted device-ID provider: script path must be absolute");
}

}  // namespace intel::dcap::poe::gen
