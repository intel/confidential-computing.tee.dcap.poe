/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config/poe_config.h"
#include "config/verification_options.h"

#include <gtest/gtest.h>

#include <chrono>
#include <stdexcept>
#include <string>
#include <variant>

namespace intel::dcap::poe::gen {

namespace {

VerifyDeviceIdsConfig config_with_script_settings() {
    VerifyDeviceIdsConfig config;
    config.pcmTrustAnchor        = "/etc/poe/anchor.pem";
    config.script.timeoutSeconds = 23;
    config.script.passthroughEnv = {"HOME", "PATH"};
    return config;
}

}  // namespace

TEST(VerificationOptionsTest, CliProviderTimeoutAndAnchorOverrideConfig) {
    auto config                    = config_with_script_settings();
    config.trustedDeviceIdProvider = "script:/configured/provider";
    VerificationCliOverrides overrides;
    overrides.provider       = "script:/cli/provider";
    overrides.timeoutSeconds = 7;
    overrides.pcmTrustAnchor = "/cli/anchor.pem";

    const auto resolved = resolve_verification_options(config, overrides);

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.executablePath, "/cli/provider");
    EXPECT_EQ(script.timeout, std::chrono::seconds{7});
    ASSERT_EQ(script.passthroughEnv.size(), 2u);
    EXPECT_EQ(script.passthroughEnv[0], "HOME");
    EXPECT_EQ(script.passthroughEnv[1], "PATH");
    ASSERT_TRUE(resolved.pcmTrustAnchor.has_value());
    EXPECT_EQ(*resolved.pcmTrustAnchor, "/cli/anchor.pem");
}

TEST(VerificationOptionsTest, ResultOwnsMergedValues) {
    VerifyDeviceIdsConfig config;
    config.script.passthroughEnv = {"HOME"};
    VerificationCliOverrides overrides;
    overrides.provider       = "script:/cli/provider";
    overrides.pcmTrustAnchor = "/cli/anchor.pem";

    const auto resolved = resolve_verification_options(config, overrides);

    overrides.provider->assign("script:/changed/provider");
    overrides.pcmTrustAnchor->assign("/changed/anchor.pem");
    config.script.passthroughEnv[0] = "PATH";

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.executablePath, "/cli/provider");
    ASSERT_EQ(script.passthroughEnv.size(), 1u);
    EXPECT_EQ(script.passthroughEnv[0], "HOME");
    ASSERT_TRUE(resolved.pcmTrustAnchor.has_value());
    EXPECT_EQ(*resolved.pcmTrustAnchor, "/cli/anchor.pem");
}

TEST(VerificationOptionsTest, ConfigScriptValuesApplyWhenCliSelectsScript) {
    auto config                    = config_with_script_settings();
    config.trustedDeviceIdProvider = "file:configured-inventory";
    VerificationCliOverrides overrides;
    overrides.provider = "script:/another/provider";

    const auto resolved = resolve_verification_options(config, overrides);

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.timeout, std::chrono::seconds{23});
    ASSERT_EQ(script.passthroughEnv.size(), 2u);
    EXPECT_EQ(script.passthroughEnv[0], "HOME");
    EXPECT_EQ(script.passthroughEnv[1], "PATH");
    ASSERT_TRUE(resolved.pcmTrustAnchor.has_value());
    EXPECT_EQ(*resolved.pcmTrustAnchor, "/etc/poe/anchor.pem");
}

TEST(VerificationOptionsTest, CliScriptProviderUsesTimeoutWhenConfigHasNoProvider) {
    VerifyDeviceIdsConfig config;
    VerificationCliOverrides overrides;
    overrides.provider       = "script:/cli/provider";
    overrides.timeoutSeconds = 6;

    const auto resolved = resolve_verification_options(config, overrides);

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.executablePath, "/cli/provider");
    EXPECT_EQ(script.timeout, std::chrono::seconds{6});
    EXPECT_TRUE(script.passthroughEnv.empty());
}

TEST(VerificationOptionsTest, CliTimeoutAppliesToConfiguredScriptProvider) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "script:/configured/provider";
    config.script.timeoutSeconds   = 23;
    VerificationCliOverrides overrides;
    overrides.timeoutSeconds = 6;

    const auto resolved = resolve_verification_options(config, overrides);

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.executablePath, "/configured/provider");
    EXPECT_EQ(script.timeout, std::chrono::seconds{6});
}

TEST(VerificationOptionsTest, DefaultTimeoutAppliesToScriptProvider) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "script:/provider";

    const auto resolved = resolve_verification_options(config, VerificationCliOverrides{});

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<ScriptProvider>(*resolved.provider));
    const auto& script = std::get<ScriptProvider>(*resolved.provider);
    EXPECT_EQ(script.timeout, std::chrono::seconds{10});
    EXPECT_TRUE(script.passthroughEnv.empty());
}

TEST(VerificationOptionsTest, CliFileProviderExposesNoScriptSettings) {
    VerifyDeviceIdsConfig config   = config_with_script_settings();
    config.trustedDeviceIdProvider = "script:/configured/provider";
    VerificationCliOverrides overrides;
    overrides.provider = "file:cli-inventory";

    const auto resolved = resolve_verification_options(config, overrides);

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<FileProvider>(*resolved.provider));
    const auto& file = std::get<FileProvider>(*resolved.provider);
    EXPECT_EQ(file.path, "cli-inventory");
}

TEST(VerificationOptionsTest, AbsentProviderIsAllowed) {
    VerifyDeviceIdsConfig config = config_with_script_settings();

    const auto resolved = resolve_verification_options(config, VerificationCliOverrides{});

    EXPECT_FALSE(resolved.provider.has_value());
    ASSERT_TRUE(resolved.pcmTrustAnchor.has_value());
    EXPECT_EQ(*resolved.pcmTrustAnchor, "/etc/poe/anchor.pem");
}

TEST(VerificationOptionsTest, TimeoutOverrideWithFileProviderIsRejected) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "file:/inventory";
    VerificationCliOverrides overrides;
    overrides.timeoutSeconds = 5;

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, TimeoutOverrideWithoutProviderIsRejected) {
    VerifyDeviceIdsConfig config;
    VerificationCliOverrides overrides;
    overrides.timeoutSeconds = 5;

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, TimeoutOverrideMustBePositive) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "script:/provider";

    for (const int timeout : {0, -1}) {
        VerificationCliOverrides overrides;
        overrides.timeoutSeconds = timeout;
        EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
    }
}

TEST(VerificationOptionsTest, AnchorOverrideMustNotBeEmpty) {
    VerifyDeviceIdsConfig config;
    VerificationCliOverrides overrides;
    overrides.pcmTrustAnchor = "";

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, InvalidCliProviderIsRejected) {
    VerifyDeviceIdsConfig config;
    VerificationCliOverrides overrides;
    overrides.provider = "script:relative";

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, InvalidConfiguredProviderCannotBeHiddenByCliProvider) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "script:relative";
    VerificationCliOverrides overrides;
    overrides.provider = "file:cli-inventory";

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, InvalidConfiguredTimeoutCannotBeHiddenByCliValues) {
    VerifyDeviceIdsConfig config;
    config.script.timeoutSeconds = 0;
    VerificationCliOverrides overrides;
    overrides.provider       = "script:/cli/provider";
    overrides.timeoutSeconds = 5;

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, InvalidConfiguredPassthroughNameCannotBeHiddenByCliProvider) {
    VerifyDeviceIdsConfig config;
    config.script.passthroughEnv = {""};
    VerificationCliOverrides overrides;
    overrides.provider = "script:/cli/provider";

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);

    config.script.passthroughEnv = {"BAD=name"};
    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);

    config.script.passthroughEnv = {std::string{"bad\0name", 8}};
    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, EmptyConfiguredAnchorCannotBeHiddenByCliAnchor) {
    VerifyDeviceIdsConfig config;
    config.pcmTrustAnchor = "";
    VerificationCliOverrides overrides;
    overrides.pcmTrustAnchor = "/cli/anchor.pem";

    EXPECT_THROW(static_cast<void>(resolve_verification_options(config, overrides)), std::invalid_argument);
}

TEST(VerificationOptionsTest, ConfigProviderWinsOnlyWhenCliIsAbsent) {
    VerifyDeviceIdsConfig config;
    config.trustedDeviceIdProvider = "file:configured";

    const auto resolved = resolve_verification_options(config, VerificationCliOverrides{});

    ASSERT_TRUE(resolved.provider.has_value());
    ASSERT_TRUE(std::holds_alternative<FileProvider>(*resolved.provider));
    const auto& file = std::get<FileProvider>(*resolved.provider);
    EXPECT_EQ(file.path, "configured");
}

}  // namespace intel::dcap::poe::gen
