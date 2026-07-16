/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "constants.h"
#include "poe_config.h"

#include <gtest/gtest.h>

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <string>

using namespace intel::dcap::poe::gen;

namespace {

class PoeConfigTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;

    void SetUp() override {
        // Use a directory unique to this process and test so concurrent or
        // sharded runs cannot collide or observe each other's leftover state.
        const auto* info =
            ::testing::UnitTest::GetInstance()->current_test_info();
        tmpDir = std::filesystem::temp_directory_path() /
                 ("poe_cfg_ut_" + std::to_string(::getpid()) + "_" +
                  (info ? info->name() : "test"));
        std::filesystem::remove_all(tmpDir);
        std::filesystem::create_directories(tmpDir);
    }
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    }
    std::string write(const std::string& content,
                      const std::string& name = "poe-gen-tool.cfg") {
        const auto path = (tmpDir / name).string();
        std::ofstream f(path);
        f << content;
        return path;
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
        "  not-before: \"2026-01-01\"\n"
        "  lifetime-days: 730\n"
        "  refresh-uri: https://example.com/{PIID}\n"
        "sign:\n"
        "  signature-provider: /usr/bin/signer\n"
        "  script:\n"
        "    timeout-seconds: 45\n"
        "    passthrough-env: [HOME, PATH]\n"
        "verify-prids:\n"
        "  trusted-prid-provider: /usr/bin/prids\n"
        "  pcm-trust-anchor: /anchor.pem\n");

    const auto cfg = load_poe_config(path);
    EXPECT_EQ(cfg.signer.x5chain.value_or(""), "/chain.pem");
    EXPECT_EQ(cfg.signer.name.value_or(""), "Intel Corporation");
    EXPECT_EQ(cfg.signer.kid, "deadbeef");
    EXPECT_EQ(cfg.endorsement.ownerName.value_or(""), "My Owner");
    EXPECT_EQ(cfg.endorsement.notBefore.value_or(""), "2026-01-01");
    ASSERT_TRUE(cfg.endorsement.lifetimeDays.has_value());
    EXPECT_EQ(*cfg.endorsement.lifetimeDays, 730);
    EXPECT_EQ(cfg.endorsement.refreshUri.value_or(""),
              "https://example.com/{PIID}");
    EXPECT_EQ(cfg.sign.signatureProvider.value_or(""), "/usr/bin/signer");
    ASSERT_TRUE(cfg.sign.script.timeoutSeconds.has_value());
    EXPECT_EQ(*cfg.sign.script.timeoutSeconds, 45);
    ASSERT_EQ(cfg.sign.script.passthroughEnv.size(), 2u);
    EXPECT_EQ(cfg.sign.script.passthroughEnv[0], "HOME");
    EXPECT_EQ(cfg.verifyPrids.trustedPridProvider.value_or(""),
              "/usr/bin/prids");
    EXPECT_EQ(cfg.verifyPrids.pcmTrustAnchor.value_or(""), "/anchor.pem");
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
                              "  not-after: \"2027-01-01\"\n")),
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
    ::setenv("POE_GEN_TOOL_CONFIG", path.c_str(), /*overwrite=*/1);
    EXPECT_EQ(resolve_config_path(), path);
    ::unsetenv("POE_GEN_TOOL_CONFIG");
}

TEST_F(PoeConfigTest, ResolveConfigPath_NoneFound_ReturnsEmpty) {
    ::setenv("POE_GEN_TOOL_CONFIG",
             (tmpDir / "does-not-exist.cfg").string().c_str(), 1);
    EXPECT_TRUE(resolve_config_path().empty());
    ::unsetenv("POE_GEN_TOOL_CONFIG");
}
