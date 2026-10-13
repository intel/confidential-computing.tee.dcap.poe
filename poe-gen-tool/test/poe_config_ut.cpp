/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "constants.h"
#include "file_utils.h"
#include "config/poe_config.h"
#include "scoped_env_var.h"
#include "temp_dir.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <variant>

namespace intel::dcap::poe::gen {

namespace {

class PoeConfigTest : public ::testing::Test {
protected:
    test::TempDir tmpDir;

    std::string write(const std::string& content,
                      const std::string& name = "poe-gen-tool.cfg") {
        const auto path = tmpDir / name;
        shared::write_file(path, content);
        return path.string();
    }
};

std::string thrown_message(const std::function<void()>& fn) {
    try {
        fn();
    } catch (const std::exception& e) {
        return e.what();
    }
    return {};
}

}  // namespace

TEST_F(PoeConfigTest, FullConfig_ParsedIntoSections) {
    const auto path = write(
        "config-schema-version: 1\n"
        "signer:\n"
        "  x5chain: /chain.pem\n"
        "  name: Intel Corporation\n"
        "  kid: deadbeef\n"
        "endorsement:\n"
        "  owner-name: My Owner\n"
        "  not-before: \"2026-01-01T00:00:00Z\"\n"
        "  lifetime-days: 730\n"
        "  refresh-uri: https://example.com/{PIID}\n"
        "sign:\n"
        "  signature-provider: /usr/bin/signer\n"
        "  script:\n"
        "    timeout-seconds: 45\n"
        "    passthrough-env: [HOME, PATH]\n"
        "verify-devid:\n"
        "  trusted-devid-provider: file:/usr/bin/device-id-inventory\n"
        "  pcm-trust-anchor: /anchor.pem\n"
        "  script:\n"
        "    timeout-seconds: 12\n"
        "    passthrough-env: [INVENTORY_API_TOKEN_FILE]\n");

    const auto cfg = load_poe_config(path);
    EXPECT_EQ(cfg.signer.x5chain.value_or(""), "/chain.pem");
    EXPECT_EQ(cfg.signer.name.value_or(""), "Intel Corporation");
    EXPECT_EQ(cfg.signer.kid, "deadbeef");
    EXPECT_EQ(cfg.endorsement.ownerName.value_or(""), "My Owner");
    EXPECT_EQ(cfg.endorsement.notBefore.value_or(""), "2026-01-01T00:00:00Z");
    ASSERT_TRUE(cfg.endorsement.lifetimeDays.has_value());
    EXPECT_EQ(*cfg.endorsement.lifetimeDays, 730);
    EXPECT_EQ(cfg.endorsement.refreshUri.value_or(""),
              "https://example.com/{PIID}");
    EXPECT_EQ(cfg.sign.signatureProvider.value_or(""), "/usr/bin/signer");
    ASSERT_TRUE(cfg.sign.script.timeoutSeconds.has_value());
    EXPECT_EQ(*cfg.sign.script.timeoutSeconds, 45);
    ASSERT_EQ(cfg.sign.script.passthroughEnv.size(), 2u);
    EXPECT_EQ(cfg.sign.script.passthroughEnv[0], "HOME");
    EXPECT_EQ(cfg.sign.script.passthroughEnv[1], "PATH");
    EXPECT_EQ(cfg.verifyDeviceIds.trustedDeviceIdProvider.value_or(""),
              "file:/usr/bin/device-id-inventory");
    EXPECT_EQ(cfg.verifyDeviceIds.pcmTrustAnchor.value_or(""), "/anchor.pem");
    ASSERT_TRUE(cfg.verifyDeviceIds.script.timeoutSeconds.has_value());
    EXPECT_EQ(*cfg.verifyDeviceIds.script.timeoutSeconds, 12);
    ASSERT_EQ(cfg.verifyDeviceIds.script.passthroughEnv.size(), 1u);
    EXPECT_EQ(cfg.verifyDeviceIds.script.passthroughEnv[0],
              "INVENTORY_API_TOKEN_FILE");
}

TEST_F(PoeConfigTest, KidDefaultsToAuto_WhenOmitted) {
    const auto cfg = load_poe_config(
        write("config-schema-version: 1\nsigner:\n  name: s\n"));
    EXPECT_EQ(cfg.signer.kid, "auto");
}

TEST_F(PoeConfigTest, ExplicitNull_TreatedAsUnset) {
    const auto cfg = load_poe_config(
        write("config-schema-version: 1\n"
              "endorsement:\n"
              "  not-before: null\n"
              "  lifetime-days: 1825\n"));
    EXPECT_FALSE(cfg.endorsement.notBefore.has_value());
    ASSERT_TRUE(cfg.endorsement.lifetimeDays.has_value());
    EXPECT_EQ(*cfg.endorsement.lifetimeDays, 1825);
}

TEST_F(PoeConfigTest, MissingFile_Throws) {
    EXPECT_THROW(load_poe_config((tmpDir / "absent.cfg").string()),
                 std::runtime_error);
}

TEST_F(PoeConfigTest, NonMapTopLevel_Throws) {
    EXPECT_THROW(load_poe_config(write("- a\n- b\n")), std::runtime_error);
}

TEST_F(PoeConfigTest, MissingSchemaVersion_Throws) {
    const auto msg = thrown_message(
        [&] { load_poe_config(write("signer:\n  name: s\n")); });
    EXPECT_NE(msg.find("config-schema-version"), std::string::npos);
}

TEST_F(PoeConfigTest, WrongSchemaVersion_Throws) {
    EXPECT_THROW(load_poe_config(write("config-schema-version: 2\n")),
                 std::runtime_error);
}

TEST_F(PoeConfigTest, UnknownTopLevelSection_Throws) {
    const auto msg = thrown_message([&] {
        load_poe_config(write("config-schema-version: 1\nbogus:\n  k: v\n"));
    });
    EXPECT_NE(msg.find("bogus"), std::string::npos);
}

TEST_F(PoeConfigTest, UnknownKeyInSection_Throws) {
    const auto msg = thrown_message([&] {
        load_poe_config(
            write("config-schema-version: 1\nsigner:\n  bogus-key: v\n"));
    });
    EXPECT_NE(msg.find("bogus-key"), std::string::npos);
}

TEST_F(PoeConfigTest, UnknownKeyInVerifyDeviceIdsSection_Throws) {
    const auto msg = thrown_message([&] {
        load_poe_config(write("config-schema-version: 1\n"
                              "verify-devid:\n  bogus-key: v\n"));
    });
    EXPECT_NE(msg.find("bogus-key"), std::string::npos);
    EXPECT_NE(msg.find("verify-devid"), std::string::npos);
}

TEST_F(PoeConfigTest, MultipleViolations_ReportedInOnePass) {
    const auto msg = thrown_message([&] {
        load_poe_config(write(
            "config-schema-version: 1\n"
            "signer:\n  unknown-a: v\n"
            "bogus-section:\n  x: y\n"));
    });
    EXPECT_NE(msg.find("unknown-a"), std::string::npos);
    EXPECT_NE(msg.find("bogus-section"), std::string::npos);
}

TEST_F(PoeConfigTest, LifetimeDaysAndNotAfter_MutuallyExclusive) {
    EXPECT_THROW(
        load_poe_config(write("config-schema-version: 1\n"
                              "endorsement:\n"
                              "  lifetime-days: 30\n"
                              "  not-after: \"2027-01-01T00:00:00Z\"\n")),
        std::runtime_error);
}

TEST_F(PoeConfigTest, WrongScalarType_Throws) {
    EXPECT_THROW(
        load_poe_config(write("config-schema-version: 1\n"
                              "signer:\n  name: [a, b]\n")),
        std::runtime_error);
}

TEST_F(PoeConfigTest, LifetimeDaysNotInt_Throws) {
    EXPECT_THROW(
        load_poe_config(write("config-schema-version: 1\n"
                              "endorsement:\n  lifetime-days: not-a-number\n")),
        std::runtime_error);
}

TEST_F(PoeConfigTest, PassthroughEnvNotList_Throws) {
    EXPECT_THROW(
        load_poe_config(write("config-schema-version: 1\n"
                              "sign:\n  script:\n    passthrough-env: scalar\n")),
        std::runtime_error);
}

TEST_F(PoeConfigTest, UnknownScriptKey_Throws) {
    const auto msg = thrown_message([&] {
        load_poe_config(write("config-schema-version: 1\n"
                              "sign:\n  script:\n    bogus: 1\n"));
    });
    EXPECT_NE(msg.find("bogus"), std::string::npos);
}

TEST_F(PoeConfigTest, MagicYamlOpener_Accepted) {
    const auto cfg = load_poe_config(write(
        "%YAML 1.2\n---\nconfig-schema-version: 1\nsigner:\n  name: s\n"));
    EXPECT_EQ(cfg.signer.name.value_or(""), "s");
}

TEST_F(PoeConfigTest, ResolveConfigPath_EnvOverrideWins) {
    const auto path = write("config-schema-version: 1\n");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", path);

    EXPECT_EQ(resolve_config_path(), path);
}

TEST_F(PoeConfigTest, ResolveConfigPath_NoneFound_ReturnsEmpty) {
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", (tmpDir / "does-not-exist.cfg").string());

    EXPECT_TRUE(resolve_config_path().empty());
}

TEST(ConfigSourceTest, NulloptMapsToMonostate) {
    const auto source = make_config_source(std::nullopt);

    EXPECT_TRUE(std::holds_alternative<std::monostate>(source));
}

TEST(ConfigSourceTest, ExplicitPathMapsToString) {
    const auto source = make_config_source(std::optional<std::string>{"explicit.cfg"});

    ASSERT_TRUE(std::holds_alternative<std::string>(source));
    EXPECT_EQ(std::get<std::string>(source), "explicit.cfg");
}

TEST(ConfigSourceTest, EngagedEmptyPathMapsToEmptyString) {
    const auto source = make_config_source(std::optional<std::string>{std::string{}});

    ASSERT_TRUE(std::holds_alternative<std::string>(source));
    EXPECT_TRUE(std::get<std::string>(source).empty());
}

TEST_F(PoeConfigTest, ResolveConfig_ExplicitPathWinsOverEnvironment) {
    const auto environment_path = write(
        "config-schema-version: 1\nsigner:\n  name: Environment\n", "environment.cfg");
    const auto explicit_path = write(
        "config-schema-version: 1\nsigner:\n  name: Explicit\n", "explicit.cfg");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", environment_path);

    const auto cfg = resolve_config(ConfigSource{explicit_path});

    EXPECT_EQ(cfg.signer.name.value_or(""), "Explicit");
}

TEST_F(PoeConfigTest, ResolveConfig_ExplicitMissingPathDoesNotUseEnvironment) {
    const auto environment_path = write(
        "config-schema-version: 1\nsigner:\n  name: Environment\n", "environment.cfg");
    const auto explicit_path = (tmpDir / "missing.cfg").string();
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", environment_path);

    EXPECT_THROW(resolve_config(ConfigSource{explicit_path}),
                 std::runtime_error);
}

TEST_F(PoeConfigTest, ResolveConfig_ExplicitEmptyPathDoesNotUseEnvironment) {
    const auto environment_path = write(
        "config-schema-version: 1\nsigner:\n  name: Environment\n", "environment.cfg");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", environment_path);

    EXPECT_THROW(resolve_config(ConfigSource{std::string{}}),
                 std::runtime_error);
}

TEST_F(PoeConfigTest, ResolveConfig_MonostateUsesEnvironment) {
    const auto environment_path = write(
        "config-schema-version: 1\nsigner:\n  name: Environment\n", "environment.cfg");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", environment_path);

    const auto cfg = resolve_config(ConfigSource{std::monostate{}});

    EXPECT_EQ(cfg.signer.name.value_or(""), "Environment");
}

TEST_F(PoeConfigTest, ResolveConfig_NoCandidateReturnsDefaultConfig) {
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", (tmpDir / "does-not-exist.cfg").string());

    const auto cfg = resolve_config(ConfigSource{std::monostate{}});

    EXPECT_EQ(cfg.signer.kid, "auto");
    EXPECT_FALSE(cfg.signer.name.has_value());
}

TEST_F(PoeConfigTest, ResolveConfig_SnapshotIsReturnedWithoutDiscovery) {
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", "");
    PoeConfig snapshot;
    snapshot.signer.name = "Snapshot";

    const auto cfg = resolve_config(ConfigSource{snapshot});

    EXPECT_EQ(cfg.signer.name.value_or(""), "Snapshot");
}

}  // namespace intel::dcap::poe::gen
