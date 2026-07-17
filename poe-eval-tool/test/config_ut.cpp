/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/config.h"

#include <gtest/gtest.h>

#include <unistd.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

class TempDirConfigTest : public ::testing::Test {
protected:
    std::filesystem::path tmp_dir;

    void SetUp() override {
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        tmp_dir          = std::filesystem::temp_directory_path() /
                  ("poe_eval_tool_config_ut_" + std::to_string(::getpid()) + "_" + (info ? info->name() : "test"));
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
    }

    void TearDown() override { std::filesystem::remove_all(tmp_dir); }

    std::filesystem::path path(const std::string& name) const { return tmp_dir / name; }
};

}  // namespace

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_ValidConfig_Succeeds) {
    std::string config_content = R"(
config-schema-version: 1
trust:
  poe-trust-anchor: "my_anchor.pem"
logging:
  verbosity: "debug"
  ansi-colour: "always"
)";
    auto cfg_path              = path("valid_config.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    IdOwnerConfig cfg;
    EXPECT_NO_THROW({ cfg = load_id_owner_config(cfg_path.string()); });

    EXPECT_EQ(cfg.schemaVersion, 1);
    ASSERT_TRUE(cfg.trustAnchor.has_value());
    EXPECT_EQ(*cfg.trustAnchor, "my_anchor.pem");
    EXPECT_EQ(cfg.verbosity, shared::LogLevel::kDebug);
    EXPECT_EQ(cfg.ansiColour, shared::AnsiColourMode::kAlways);
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_Defaults_Succeeds) {
    std::string config_content = R"(
config-schema-version: 1
)";
    auto cfg_path              = path("defaults_config.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    IdOwnerConfig cfg;
    EXPECT_NO_THROW({ cfg = load_id_owner_config(cfg_path.string()); });

    EXPECT_EQ(cfg.schemaVersion, 1);
    EXPECT_FALSE(cfg.trustAnchor.has_value());
    EXPECT_EQ(cfg.verbosity, shared::LogLevel::kWarn);
    EXPECT_EQ(cfg.ansiColour, shared::AnsiColourMode::kAuto);
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_InvalidVerbosity_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 1
logging:
  verbosity: "invalid_level"
)";
    auto cfg_path              = path("invalid_verbosity.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("verbosity"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_InvalidAnsiColour_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 1
logging:
  ansi-colour: "sometimes"
)";
    auto cfg_path              = path("invalid_colour.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("ansi-colour"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_SchemaVersionNotOne_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 2
)";
    auto cfg_path              = path("schema_version_2.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("config-schema-version"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_SchemaVersionMissing_ThrowsRuntimeError) {
    std::string config_content = R"(
logging:
  verbosity: "info"
)";
    auto cfg_path              = path("schema_version_missing.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("config-schema-version"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_NonExistentFile_ThrowsRuntimeError) {
    auto cfg_path = path("does_not_exist.yml");
    EXPECT_THROW({ load_id_owner_config(cfg_path.string()); }, std::runtime_error);
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_InvalidYaml_ThrowsRuntimeError) {
    std::string invalid_yaml = "{invalid_yaml";
    auto cfg_path            = path("invalid.yml");
    std::ofstream out(cfg_path);
    out << invalid_yaml;
    out.close();

    EXPECT_THROW({ load_id_owner_config(cfg_path.string()); }, std::runtime_error);
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_TrustNotMap_ThrowsRuntimeError) {
    std::string invalid_config = R"(
config-schema-version: 1
trust: "not a map"
)";
    auto cfg_path              = path("trust_not_map.yml");
    std::ofstream out(cfg_path);
    out << invalid_config;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("trust"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_UnknownTopLevelKey_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 1
unknown-key: "value"
)";
    auto cfg_path              = path("unknown_top.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("unknown-key"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_UnknownTrustKey_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 1
trust:
  poe-trust-anchor: "anchor.pem"
  unknown-trust-key: "value"
)";
    auto cfg_path              = path("unknown_trust.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("unknown-trust-key"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_UnknownLoggingKey_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: 1
logging:
  verbosity: "info"
  unknown-logging-key: "value"
)";
    auto cfg_path              = path("unknown_logging.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("unknown-logging-key"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_MultipleUnknownKeys_ReportsAllInOnePass) {
    std::string config_content = R"(
config-schema-version: 1
unknown-top-key: "value"
trust:
  poe-trust-anchor: "anchor.pem"
  unknown-trust-key: "value"
logging:
  verbosity: "info"
  unknown-logging-key: "value"
)";
    auto cfg_path              = path("unknown_multiple.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("unknown-top-key"), std::string::npos);
        EXPECT_NE(msg.find("unknown-trust-key"), std::string::npos);
        EXPECT_NE(msg.find("unknown-logging-key"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_MultipleMixedViolations_ReportsAllInOnePass) {
    // Deliberately mixes violation *kinds* (unknown key, bad schema-version, bad verbosity enum,
    // bad ansi-colour type) to prove the loader collects across all validation classes, not just
    // unknown keys, in a single pass (SPEC.md:1268).
    std::string config_content = R"(
config-schema-version: 2
unknown-top-key: "value"
logging:
  verbosity: "invalid_level"
  ansi-colour: 123
)";
    auto cfg_path              = path("mixed_violations.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("unknown-top-key"), std::string::npos);
        EXPECT_NE(msg.find("config-schema-version"), std::string::npos);
        EXPECT_NE(msg.find("verbosity"), std::string::npos);
        EXPECT_NE(msg.find("ansi-colour"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_NonScalarKey_DoesNotShortCircuitCollection) {
    // A non-scalar (sequence) top-level key must not throw out of collect_unknown_keys before
    // other violations in the same document are collected.
    std::string config_content = R"(
config-schema-version: 1
unknown-top-key: "value"
? [a, b]
: "value"
)";
    auto cfg_path              = path("non_scalar_key.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("unknown-top-key"), std::string::npos);
        EXPECT_NE(msg.find("<non-scalar>"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, LoadIdOwnerConfig_SchemaVersionStringType_ThrowsRuntimeError) {
    std::string config_content = R"(
config-schema-version: "1"
)";
    auto cfg_path              = path("schema_string.yml");
    std::ofstream out(cfg_path);
    out << config_content;
    out.close();

    try {
        load_id_owner_config(cfg_path.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& e) {
        EXPECT_NE(std::string(e.what()).find("config-schema-version"), std::string::npos);
    }
}

TEST_F(TempDirConfigTest, ResolveConfigPath_EnvOverrideWins) {
    auto cfg_path = path("id_owner_env.cfg");
    std::ofstream(cfg_path) << "config-schema-version: 1\n";
    ::setenv("POE_EVAL_TOOL_CONFIG", cfg_path.string().c_str(), /*overwrite=*/1);

    EXPECT_EQ(resolve_config_path(), cfg_path.string());

    ::unsetenv("POE_EVAL_TOOL_CONFIG");
}

TEST_F(TempDirConfigTest, ResolveConfigPath_NoneFound_ReturnsEmpty) {
    ::setenv("POE_EVAL_TOOL_CONFIG", path("does-not-exist.cfg").string().c_str(), /*overwrite=*/1);

    EXPECT_TRUE(resolve_config_path().empty());

    ::unsetenv("POE_EVAL_TOOL_CONFIG");
}

}  // namespace intel::dcap::poe::eval
