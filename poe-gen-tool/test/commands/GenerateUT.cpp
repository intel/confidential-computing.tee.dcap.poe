/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../poe_tool_test_helpers.h"
#include "../pem_test_helpers.h"
#include "constants.h"
#include "generate.h"
#include "key_loader.h"
#include "platform_ids.h"
#include "poe_config.h"

#include <cbor.h>

#include <cstring>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

using namespace intel::tools::poe;

static constexpr const char* kValidKidHex =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f";

TEST(GenerateParseTest, GenerateHelp_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "generate", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(GenerateParseTest, GenerateNoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "generate"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(GenerateParseTest, GenerateWithInputFile_ReturnsOptions) {
    auto r = runParse({"poe-gen-tool", "generate", "platform_identifiers.json"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,  Command::kGenerate);
    EXPECT_EQ(opts.fileName, "platform_identifiers.json");
    EXPECT_TRUE(opts.outFile.empty());
    EXPECT_TRUE(opts.generate.signerName.empty());
    EXPECT_TRUE(opts.generate.ownerName.empty());
}

TEST(GenerateParseTest, GenerateAllFlags_Parsed) {
    auto r = runParse({
        "poe-gen-tool", "generate",
        "--signer-name",   "Intel Corp",
        "--owner-name",    "My Owner",
        "--kid",           "key-001",
        "--not-before",    "2026-01-01",
        "--not-after",     "2027-01-01",
        "--refresh-uri",   "https://example.com/corim",
        "--out",           "out.cbor",
        "--config",        "custom.yml",
        "platform_identifiers.json"
    });
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,                Command::kGenerate);
    EXPECT_EQ(opts.fileName,               "platform_identifiers.json");
    EXPECT_EQ(opts.outFile,                "out.cbor");
    EXPECT_EQ(opts.generate.signerName,    "Intel Corp");
    EXPECT_EQ(opts.generate.ownerName,     "My Owner");
    EXPECT_EQ(opts.generate.kid,           "key-001");
    EXPECT_EQ(opts.generate.notBefore,     "2026-01-01");
    EXPECT_EQ(opts.generate.notAfter,      "2027-01-01");
    EXPECT_EQ(opts.generate.refreshUri,    "https://example.com/corim");
    EXPECT_EQ(opts.generate.configFile,    "custom.yml");
}

TEST(GenerateParseTest, GenerateShortFlags_Parsed) {
    auto r = runParse({
        "poe-gen-tool", "generate",
        "-S", "Intel Corp",
        "-O", "Owner",
        "-x", "chain.pem",
        "-o", "out.cbor",
        "platform_identifiers.json"
    });
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.signerName,  "Intel Corp");
    EXPECT_EQ(opts.generate.ownerName,   "Owner");
    EXPECT_EQ(opts.generate.x5chainFile, "chain.pem");
    EXPECT_EQ(opts.outFile,              "out.cbor");
}

TEST(GenerateParseTest, LifetimeDaysFlag_SetsDiscriminator) {
    auto r = runParse({
        "poe-gen-tool", "generate", "--lifetime-days", "30",
        "platform_identifiers.json"
    });
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.lifetimeDays,    30);
    EXPECT_TRUE(opts.generate.lifetimeDaysSet);
}

TEST(GenerateParseTest, LifetimeDaysFlag_NotSet_DiscriminatorFalse) {
    auto r = runParse({"poe-gen-tool", "generate", "platform_identifiers.json"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_FALSE(std::get<ParsedOptions>(r).generate.lifetimeDaysSet);
}

class ConfigTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    std::filesystem::path cfgPath;

    void SetUp() override {
        tmpDir  = std::filesystem::temp_directory_path() / "poe_config_test";
        std::filesystem::create_directories(tmpDir);
        cfgPath = tmpDir / "poe-gen-tool.yml";
    }
    void TearDown() override {
        std::filesystem::remove_all(tmpDir);
    }
    void writeConfig(const std::string& content) {
        std::ofstream f(cfgPath);
        f << content;
    }
};

TEST_F(ConfigTest, MissingFile_ReturnsDefaults) {
    const auto cfg = load_poe_config((tmpDir / "nonexistent.yml").string());
    EXPECT_TRUE(cfg.signerName.empty());
    EXPECT_TRUE(cfg.owner.empty());
    EXPECT_EQ(cfg.validityDays, 365);
    EXPECT_FALSE(cfg.distributionUrl.has_value());
}

TEST_F(ConfigTest, FullConfig_ParsedCorrectly) {
    writeConfig(
        "signer_name: Intel Corporation\n"
        "owner: My Owner\n"
        "validity_days: 730\n"
        "kid: my-key\n"
        "distribution_url: https://example.com/corim\n");

    const auto cfg = load_poe_config(cfgPath.string());
    EXPECT_EQ(cfg.signerName,   "Intel Corporation");
    EXPECT_EQ(cfg.owner,        "My Owner");
    EXPECT_EQ(cfg.validityDays, 730);
    EXPECT_EQ(cfg.kid,          "my-key");
    ASSERT_TRUE(cfg.distributionUrl.has_value());
    EXPECT_EQ(*cfg.distributionUrl, "https://example.com/corim");
}

TEST_F(ConfigTest, PartialConfig_MissingKeysAreDefault) {
    writeConfig("signer_name: Partial Signer\nkid: k1\n");
    const auto cfg = load_poe_config(cfgPath.string());
    EXPECT_EQ(cfg.signerName,   "Partial Signer");
    EXPECT_TRUE(cfg.owner.empty());
    EXPECT_EQ(cfg.validityDays, 365);
    EXPECT_FALSE(cfg.distributionUrl.has_value());
}

TEST_F(ConfigTest, InvalidYaml_ThrowsRuntimeError) {
    writeConfig("signer_name: [\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, NonPositiveValidityDays_Throws) {
    writeConfig("signer_name: s\nowner: o\nkid: k\nvalidity_days: 0\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, ValidityDaysAtMax_Accepted) {
    writeConfig("signer_name: s\nowner: o\nkid: k\nvalidity_days: "
                + std::to_string(constants::kMaxValidityDays) + "\n");
    const auto cfg = load_poe_config(cfgPath.string());
    EXPECT_EQ(cfg.validityDays, constants::kMaxValidityDays);
}

TEST_F(ConfigTest, ValidityDaysOneAboveMax_Throws) {
    writeConfig("signer_name: s\nowner: o\nkid: k\nvalidity_days: "
                + std::to_string(constants::kMaxValidityDays + 1) + "\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, NonMapTopLevel_Throws) {
    writeConfig("- just\n- a\n- sequence\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, ValidityDaysNotInt_ThrowsRuntimeError) {
    writeConfig("signer_name: s\nowner: o\nkid: k\nvalidity_days: \"abc\"\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, SignerNameWrongType_ThrowsRuntimeError) {
    writeConfig("signer_name: [a, b, c]\nowner: o\nkid: k\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, DistributionUrlWrongType_ThrowsRuntimeError) {
    writeConfig("signer_name: s\nowner: o\nkid: k\n"
                "distribution_url: {nested: map}\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

class GenerateTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;

    void SetUp() override {
        tmpDir = std::filesystem::temp_directory_path() / "poe_generate_test";
        std::filesystem::create_directories(tmpDir);
    }
    void TearDown() override {
        std::filesystem::remove_all(tmpDir);
    }

    std::string write_platform_ids(const std::string& piid = "aabbccddeeff00112233445566778899") {
        const auto path = (tmpDir / "platform_ids.json").string();
        std::ofstream f(path);
        f << "{\"syntaxVersion\":1,\"platformInstanceId\":\"" << piid << "\"}\n";
        return path;
    }

    std::string write_raw(const std::string& contents,
                          const std::string& fname = "platform_ids.json") {
        const auto path = (tmpDir / fname).string();
        std::ofstream f(path);
        f << contents;
        return path;
    }

    std::string write_config() {
        const auto path = (tmpDir / "poe-gen-tool.yml").string();
        std::ofstream f(path);
        f << "signer_name: Test Signer\n"
          << "owner: Test Owner\n"
          << "kid: \"" << kValidKidHex << "\"\n";
        return path;
    }
};

TEST_F(GenerateTest, ValidInput_ProducesNonEmptyOutputFile) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = out_path;

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(out_path));
    EXPECT_GT(std::filesystem::file_size(out_path), 0U);
}

TEST_F(GenerateTest, MissingSigner_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto out_path = (tmpDir / "out.cbor").string();

    const auto cfg_path = (tmpDir / "no_signer.yml").string();
    std::ofstream f(cfg_path);
    f << "owner: Owner\nkid: \"" << kValidKidHex << "\"\n";
    f.close();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = out_path;

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, MissingInputFile_ReturnsError) {
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = (tmpDir / "nonexistent.json").string();
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, ExplicitConfigNonexistent_ReturnsError) {
    const auto ids_path = write_platform_ids();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = (tmpDir / "typoed-poe-gen-tool.yml").string();
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.signerName = "Sig";
    gp.ownerName  = "Own";
    gp.kid        = kValidKidHex;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, CLIOverridesConfig) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = out_path;
    gp.signerName = "CLI Signer";
    gp.ownerName  = "CLI Owner";

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(out_path));
}

TEST_F(GenerateTest, OutputToDirectory_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = tmpDir.string();  // a directory, not a file

    EXPECT_EQ(run_generate(gp), ExitCode::Operational);
}

TEST_F(GenerateTest, DefaultOutPath_DerivedFromInputBasename) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    const auto expected = (tmpDir / "platform_ids.ctx.cbor").string();
    EXPECT_TRUE(std::filesystem::exists(expected));
    EXPECT_GT(std::filesystem::file_size(expected), 0U);
}

TEST_F(GenerateTest, PiidWrongLength_ReturnsError) {
    const auto ids_path = write_platform_ids("aabbccddeeff001122334455");  // 12 B
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, Piid32Bytes_CoEV_Accepted) {
    const std::string coev_piid(64, 'a');
    const auto ids_path = write_platform_ids(coev_piid);
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    EXPECT_GT(std::filesystem::file_size(gp.outFile), 0U);
}

TEST_F(GenerateTest, PiidOddLengthHex_ReturnsError) {
    const auto ids_path = write_platform_ids("aabbccddeeff001122334455667788");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, PiidNonHex_ReturnsError) {
    const auto ids_path = write_platform_ids("zzzzccddeeff00112233445566778899");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, MalformedJson_ReturnsError) {
    const auto ids_path = write_raw("not json", "platform_ids.json");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, JsonMissingPlatformInstanceId_ReturnsError) {
    const auto ids_path = write_raw("{\"syntaxVersion\":1}\n", "platform_ids.json");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, JsonPiidNotString_ReturnsError) {
    const auto ids_path = write_raw(
        "{\"syntaxVersion\":1,\"platformInstanceId\":123}\n", "platform_ids.json");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, FutureSyntaxVersion_ReturnsError) {
    const auto ids_path = write_raw(
        "{\"syntaxVersion\":99,\"platformInstanceId\":\"aabbccddeeff00112233445566778899\"}\n",
        "platform_ids.json");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, KidWrongLength_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = (tmpDir / "bad_kid.yml").string();
    {
        std::ofstream f(cfg_path);
        f << "signer_name: s\nowner: o\nkid: short\n";
    }
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, KidNonHex_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const std::string non_hex_kid(96, 'z');
    const auto cfg_path = (tmpDir / "nonhex_kid.yml").string();
    {
        std::ofstream f(cfg_path);
        f << "signer_name: s\nowner: o\nkid: \"" << non_hex_kid << "\"\n";
    }
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, ExpirationBeforeIssue_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.notBefore  = "2027-01-01";
    gp.notAfter   = "2026-01-01";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, ExpirationEqualsIssue_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.notBefore  = "2026-01-01";
    gp.notAfter   = "2026-01-01";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, InvalidNotBefore_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.notBefore  = "not-a-date";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, NotAfterAndLifetimeDays_SameTier_Fails) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile      = ids_path;
    gp.configFile     = cfg_path;
    gp.outFile        = (tmpDir / "out.cbor").string();
    gp.notAfter       = "2027-01-01";
    gp.lifetimeDays   = 30;
    gp.lifetimeDaysSet = true;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, LifetimeDays_Only_Accepted) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile       = ids_path;
    gp.configFile      = cfg_path;
    gp.outFile         = (tmpDir / "out.cbor").string();
    gp.lifetimeDays    = 90;
    gp.lifetimeDaysSet = true;
    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(GenerateTest, LifetimeDays_ZeroOrNegative_Rejected) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile       = ids_path;
    gp.configFile      = cfg_path;
    gp.outFile         = (tmpDir / "out.cbor").string();
    gp.lifetimeDays    = 0;
    gp.lifetimeDaysSet = true;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
    gp.lifetimeDays    = -1;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, LifetimeDays_AboveMax_Rejected) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile       = ids_path;
    gp.configFile      = cfg_path;
    gp.outFile         = (tmpDir / "out.cbor").string();
    gp.lifetimeDays    = constants::kMaxValidityDays + 1;
    gp.lifetimeDaysSet = true;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, NotAfter_Only_Accepted) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.notBefore  = "2026-01-01";
    gp.notAfter   = "2026-06-01";
    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST(ParseIsoDateTest, ValidDateOnly_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2026-02-28"));
}

TEST(ParseIsoDateTest, ValidDateTime_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2026-02-28T12:34:56Z"));
}

TEST(ParseIsoDateTest, LeapYearFeb29_Accepted) {
    EXPECT_NO_THROW(parse_iso_date("2024-02-29"));
}

TEST(ParseIsoDateTest, NonLeapYearFeb29_Throws) {
    EXPECT_THROW(parse_iso_date("2026-02-29"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Feb31_Throws) {
    EXPECT_THROW(parse_iso_date("2026-02-31"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Month13_Throws) {
    EXPECT_THROW(parse_iso_date("2026-13-01"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Month00_Throws) {
    EXPECT_THROW(parse_iso_date("2026-00-15"), std::invalid_argument);
}

TEST(ParseIsoDateTest, Day00_Throws) {
    EXPECT_THROW(parse_iso_date("2026-01-00"), std::invalid_argument);
}

TEST(ParseIsoDateTest, AprilDay31_Throws) {
    EXPECT_THROW(parse_iso_date("2026-04-31"), std::invalid_argument);
}

TEST(ParseIsoDateTest, MalformedString_Throws) {
    EXPECT_THROW(parse_iso_date("not-a-date"), std::invalid_argument);
}

TEST(ParseIsoDateTest, TrailingGarbage_Throws) {
    EXPECT_THROW(parse_iso_date("2026-01-01garbage"), std::invalid_argument);
}

TEST_F(GenerateTest, NotBeforeFeb31_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.notBefore  = "2026-02-31";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

namespace {

cbor_item_t* map_lookup_uint(cbor_item_t* map, uint64_t key) {
    if (!map || !cbor_isa_map(map)) return nullptr;
    auto pairs = cbor_map_handle(map);
    const size_t n = cbor_map_size(map);
    for (size_t i = 0; i < n; ++i) {
        if (cbor_isa_uint(pairs[i].key) && cbor_get_int(pairs[i].key) == key) {
            return pairs[i].value;
        }
    }
    return nullptr;
}

cbor_item_t* map_lookup_tstr(cbor_item_t* map, const std::string& key) {
    if (!map || !cbor_isa_map(map)) return nullptr;
    auto pairs = cbor_map_handle(map);
    const size_t n = cbor_map_size(map);
    for (size_t i = 0; i < n; ++i) {
        if (cbor_isa_string(pairs[i].key)
            && cbor_string_length(pairs[i].key) == key.size()
            && std::memcmp(cbor_string_handle(pairs[i].key), key.data(), key.size()) == 0) {
            return pairs[i].value;
        }
    }
    return nullptr;
}

// cbor_tag_item() returns an *incremented* reference, not a borrow. The enclosing
// loaded item keeps the tagged subtree alive, so release the extra reference and
// hand back a plain view that callers can read without owning.
cbor_item_t* tag_item_view(cbor_item_t* tag) {
    cbor_item_t* item = cbor_tag_item(tag);
    cbor_item_t* extra_ref = item;
    cbor_decref(&extra_ref);
    return item;
}

std::string read_tstr(cbor_item_t* item) {
    return std::string(
        reinterpret_cast<const char*>(cbor_string_handle(item)),
        cbor_string_length(item));
}

}  // namespace

TEST_F(GenerateTest, OutputCbor_ShapeMatchesSpec) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile   = ids_path;
    gp.configFile  = cfg_path;
    gp.outFile     = out_path;
    gp.signerName  = "Spec Signer";
    gp.ownerName   = "Spec Owner";
    gp.refreshUri  = "https://example.com/d";
    gp.notBefore   = "2026-01-01";
    gp.notAfter    = "2027-01-01";
    ASSERT_EQ(run_generate(gp), ExitCode::Success);

    std::ifstream ifs(out_path, std::ios::binary | std::ios::ate);
    ASSERT_TRUE(ifs.good());
    const auto sz = static_cast<size_t>(ifs.tellg());
    ifs.seekg(0);
    std::vector<uint8_t> buf(sz);
    ifs.read(reinterpret_cast<char*>(buf.data()), sz);

    cbor_load_result lr{};
    CborLoaded outer(cbor_load(buf.data(), sz, &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    EXPECT_EQ(cbor_tag_value(outer.get()), constants::kPoeCtxTag);
    cbor_item_t* ctx = tag_item_view(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    ASSERT_EQ(cbor_map_size(ctx), 5u);

    cbor_item_t* syntax_ver   = map_lookup_uint(ctx, constants::kCtxKeySyntaxVersion);
    cbor_item_t* tool_ver     = map_lookup_uint(ctx, constants::kCtxKeyToolVersion);
    cbor_item_t* payload_bstr = map_lookup_uint(ctx, constants::kCtxKeyPayload);
    cbor_item_t* prot_bstr    = map_lookup_uint(ctx, constants::kCtxKeyProtected);
    cbor_item_t* x5chain      = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(syntax_ver,   nullptr);
    ASSERT_NE(tool_ver,     nullptr);
    ASSERT_NE(prot_bstr,    nullptr);
    ASSERT_NE(payload_bstr, nullptr);
    ASSERT_NE(x5chain,      nullptr);
    ASSERT_TRUE(cbor_isa_string(x5chain));
    EXPECT_EQ(read_tstr(x5chain), std::string(constants::kX5ChainDeferredMarker));

    ASSERT_TRUE(cbor_isa_uint(syntax_ver));
    EXPECT_EQ(cbor_get_int(syntax_ver), constants::kCtxSyntaxVersion);
    ASSERT_TRUE(cbor_isa_string(tool_ver));
    EXPECT_EQ(read_tstr(tool_ver), std::string(constants::kToolVersion));
    ASSERT_TRUE(cbor_isa_bytestring(prot_bstr));
    ASSERT_TRUE(cbor_isa_bytestring(payload_bstr));

    cbor_load_result lr2{};
    CborLoaded prot(cbor_load(cbor_bytestring_handle(prot_bstr),
                              cbor_bytestring_length(prot_bstr), &lr2));
    ASSERT_EQ(lr2.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_map(prot.get()));
    EXPECT_EQ(cbor_map_size(prot.get()), 5u);  // 1, 3, 4, 15, "tee.refresh-uri"

    cbor_item_t* alg = map_lookup_uint(prot.get(), 1);
    ASSERT_NE(alg, nullptr);
    ASSERT_TRUE(cbor_isa_negint(alg));
    EXPECT_EQ(cbor_get_int(alg), 34u);  // -(34+1) = -35

    cbor_item_t* kid = map_lookup_uint(prot.get(), 4);
    ASSERT_NE(kid, nullptr);
    ASSERT_TRUE(cbor_isa_bytestring(kid));
    EXPECT_EQ(cbor_bytestring_length(kid), 48u);

    cbor_item_t* cwt = map_lookup_uint(prot.get(), 15);
    ASSERT_NE(cwt, nullptr);
    ASSERT_TRUE(cbor_isa_map(cwt));
    EXPECT_EQ(cbor_map_size(cwt), 1u);
    cbor_item_t* iss = map_lookup_uint(cwt, 1);
    ASSERT_NE(iss, nullptr);
    ASSERT_TRUE(cbor_isa_string(iss));
    EXPECT_EQ(map_lookup_uint(prot.get(), 8), nullptr);

    cbor_item_t* refresh = map_lookup_tstr(prot.get(), "tee.refresh-uri");
    ASSERT_NE(refresh, nullptr);
    ASSERT_TRUE(cbor_isa_tag(refresh));
    EXPECT_EQ(cbor_tag_value(refresh), 32u);
    cbor_item_t* refresh_uri = tag_item_view(refresh);
    ASSERT_TRUE(cbor_isa_string(refresh_uri));
    EXPECT_EQ(map_lookup_uint(prot.get(), 9), nullptr);

    cbor_load_result lr3{};
    CborLoaded payload(cbor_load(cbor_bytestring_handle(payload_bstr),
                                 cbor_bytestring_length(payload_bstr), &lr3));
    ASSERT_EQ(lr3.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_tag(payload.get()));
    EXPECT_EQ(cbor_tag_value(payload.get()), 501u);
    cbor_item_t* corim = tag_item_view(payload.get());
    ASSERT_TRUE(cbor_isa_map(corim));
    EXPECT_EQ(cbor_map_size(corim), 4u);

    cbor_item_t* corim_id = map_lookup_uint(corim, 0);
    ASSERT_NE(corim_id, nullptr);
    ASSERT_TRUE(cbor_isa_bytestring(corim_id));
    ASSERT_EQ(cbor_bytestring_length(corim_id), 16u);
    const uint8_t* corim_uuid = cbor_bytestring_handle(corim_id);
    EXPECT_EQ(corim_uuid[6] & 0xF0u, 0x80u);
    EXPECT_EQ(corim_uuid[8] & 0xC0u, 0x80u);

    cbor_item_t* prof = map_lookup_uint(corim, 3);
    ASSERT_NE(prof, nullptr);
    ASSERT_TRUE(cbor_isa_string(prof));
    EXPECT_EQ(read_tstr(prof), "tag:intel.com,2026:tee.poe#1.0");

    cbor_item_t* validity = map_lookup_uint(corim, 4);
    ASSERT_NE(validity, nullptr);
    ASSERT_TRUE(cbor_isa_map(validity));
    cbor_item_t* nb = map_lookup_uint(validity, 0);
    cbor_item_t* na = map_lookup_uint(validity, 1);
    ASSERT_NE(nb, nullptr);
    ASSERT_NE(na, nullptr);
    ASSERT_TRUE(cbor_isa_tag(nb));
    ASSERT_TRUE(cbor_isa_tag(na));
    EXPECT_EQ(cbor_tag_value(nb), 1u);
    EXPECT_EQ(cbor_tag_value(na), 1u);
    cbor_item_t* nb_val = tag_item_view(nb);
    cbor_item_t* na_val = tag_item_view(na);
    ASSERT_TRUE(cbor_isa_uint(nb_val));
    ASSERT_TRUE(cbor_isa_uint(na_val));
    EXPECT_GT(cbor_get_int(na_val), cbor_get_int(nb_val));
    EXPECT_GT(cbor_get_int(nb_val), 1'600'000'000u);
    EXPECT_LT(cbor_get_int(na_val), 4'000'000'000u);

    cbor_item_t* tags = map_lookup_uint(corim, 1);
    ASSERT_NE(tags, nullptr);
    ASSERT_TRUE(cbor_isa_array(tags));
    ASSERT_EQ(cbor_array_size(tags), 1u);
    cbor_item_t* comid_tag = cbor_array_handle(tags)[0];
    ASSERT_TRUE(cbor_isa_tag(comid_tag));
    EXPECT_EQ(cbor_tag_value(comid_tag), 506u);  // tagged-concise-mid-tag
    cbor_item_t* comid_bstr = tag_item_view(comid_tag);
    ASSERT_TRUE(cbor_isa_bytestring(comid_bstr));

    cbor_load_result lr_comid{};
    CborLoaded comid_loaded(cbor_load(cbor_bytestring_handle(comid_bstr),
                                      cbor_bytestring_length(comid_bstr),
                                      &lr_comid));
    ASSERT_EQ(lr_comid.error.code, CBOR_ERR_NONE);
    cbor_item_t* comid = comid_loaded.get();
    ASSERT_TRUE(cbor_isa_map(comid));
    cbor_item_t* tag_identity = map_lookup_uint(comid, 1);
    ASSERT_NE(tag_identity, nullptr);
    ASSERT_TRUE(cbor_isa_map(tag_identity));
    EXPECT_EQ(cbor_map_size(tag_identity), 1u);
    cbor_item_t* tag_id = map_lookup_uint(tag_identity, 0);
    ASSERT_NE(tag_id, nullptr);
    ASSERT_TRUE(cbor_isa_bytestring(tag_id));
    ASSERT_EQ(cbor_bytestring_length(tag_id), 16u);
    const uint8_t* uuid = cbor_bytestring_handle(tag_id);
    EXPECT_EQ(uuid[6] & 0xF0u, 0x80u);
    EXPECT_EQ(uuid[8] & 0xC0u, 0x80u);
}

TEST_F(GenerateTest, OutputCbor_TagIdIsDeterministic) {
    const auto cfg_path = write_config();
    const auto ids_path = write_platform_ids();
    auto run_once = [&](const std::string& out_path) -> std::vector<uint8_t> {
        GenerateParams gp;
        gp.inputFile = ids_path;
        gp.configFile = cfg_path;
        gp.outFile    = out_path;
        gp.notBefore  = "2026-01-01";
        gp.notAfter   = "2027-01-01";
        EXPECT_EQ(run_generate(gp), ExitCode::Success);
        std::ifstream ifs(out_path, std::ios::binary | std::ios::ate);
        const auto sz = static_cast<size_t>(ifs.tellg());
        ifs.seekg(0);
        std::vector<uint8_t> buf(sz);
        ifs.read(reinterpret_cast<char*>(buf.data()), sz);
        return buf;
    };
    auto a = run_once((tmpDir / "a.cbor").string());
    auto b = run_once((tmpDir / "b.cbor").string());
    ASSERT_EQ(a, b);
}

TEST_F(GenerateTest, OutputAtomicallyReplacesExistingFile) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();
    {
        std::ofstream f(out_path, std::ios::binary);
        f << "STALE-CONTENT-MUST-BE-REPLACED";
    }
    ASSERT_GT(std::filesystem::file_size(out_path), 0U);

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = out_path;
    ASSERT_EQ(run_generate(gp), ExitCode::Success);

    std::ifstream ifs(out_path, std::ios::binary);
    char header[1] = {};
    ifs.read(header, 1);
    EXPECT_EQ(static_cast<uint8_t>(header[0]), 0xDAu);
    EXPECT_FALSE(std::filesystem::exists(out_path + ".tmp"));
}

TEST_F(GenerateTest, OutputCleansUpTempOnFailure) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto bogus    = (tmpDir / "no-such-dir" / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = bogus;
    EXPECT_EQ(run_generate(gp), ExitCode::Operational);
    EXPECT_FALSE(std::filesystem::exists(bogus + ".tmp"));
}

namespace {
namespace th = intel::tools::poe::test_helpers;
}  // namespace

class SignerResolutionTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    std::string idsPath;

    void SetUp() override {
        tmpDir = th::make_tmp_dir("poe_signer_res_ut");
        idsPath = (tmpDir / "ids.json").string();
        std::ofstream f(idsPath);
        f << R"({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899"})"
          << "\n";
    }
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    }

    std::string write_pubkey(const std::string& fname, th::PkeyPtr& outKey) {
        outKey = th::make_ec_key();
        const auto path = tmpDir / fname;
        th::write_pubkey_pem(outKey.get(), path);
        return path.string();
    }

    std::string write_single_cert_chain(const std::string& fname,
                                        const std::optional<std::string>& cn,
                                        th::PkeyPtr& outKey) {
        outKey = th::make_ec_key();
        auto cert = th::make_cert(cn, outKey.get());
        const auto path = tmpDir / fname;
        th::write_cert_pem(cert.get(), path);
        return path.string();
    }

    std::string write_three_cert_chain(const std::string& fname) {
        auto rootKey = th::make_ec_key();
        auto intKey  = th::make_ec_key();
        auto leafKey = th::make_ec_key();
        auto rootCert = th::make_cert(std::string("root"), rootKey.get());
        auto intCert  = th::make_cert(std::string("int"),  intKey.get(),
                                      std::string("root"), rootKey.get());
        auto leafCert = th::make_cert(std::string("leaf"), leafKey.get(),
                                      std::string("int"),  intKey.get());
        const auto path = tmpDir / fname;
        th::write_cert_pem(leafCert.get(), path);
        th::append_cert_pem(path, intCert.get());
        th::append_cert_pem(path, rootCert.get());
        return path.string();
    }

    CborLoaded load_ctx(const std::string& path) const {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        const auto sz = static_cast<size_t>(ifs.tellg());
        ifs.seekg(0);
        std::vector<uint8_t> buf(sz);
        ifs.read(reinterpret_cast<char*>(buf.data()), sz);
        cbor_load_result lr{};
        return CborLoaded(cbor_load(buf.data(), sz, &lr));
    }

    GenerateParams base_params(const std::string& outName = "out.cbor") {
        GenerateParams gp;
        gp.inputFile = idsPath;
        gp.outFile   = (tmpDir / outName).string();
        gp.ownerName = "Test Owner";
        return gp;
    }
};

TEST_F(SignerResolutionTest, PubkeyOnly_AutoDerivesKid_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem", key);
    gp.signerName = "Explicit Signer";

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    EXPECT_GT(std::filesystem::file_size(gp.outFile), 0u);
}

TEST_F(SignerResolutionTest, X5chainWithCn_AutoDerivesSignerAndKid_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Cert CN Signer"), key);
    gp.ownerName = "";

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, X5chainWithExplicitSignerName_OverridesCn_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("CN From Cert"), key);
    gp.signerName  = "Override Signer";

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, X5chainWithoutCn_NoSignerName_Fails) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf_nocn.pem", std::nullopt, key);
    gp.ownerName   = "";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyNotP384_Fails) {
    auto gp = base_params();
    auto key = th::make_ec_key("P-256");
    const auto path = tmpDir / "pub_p256.pem";
    th::write_pubkey_pem(key.get(), path);
    gp.pubkeyFile = path.string();
    gp.signerName = "S";

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyAndX5chain_MutuallyExclusive_Fails) {
    th::PkeyPtr pk, ck;
    auto gp = base_params();
    gp.pubkeyFile  = write_pubkey("pub.pem",  pk);
    gp.x5chainFile = write_single_cert_chain("leaf.pem", std::string("X"), ck);
    gp.signerName  = "Anything";

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyWithMatchingKid_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem", key);
    gp.signerName = "S";
    const auto info = derive_signer_info_from_pem(gp.pubkeyFile);
    std::string hex;
    hex.reserve(info.kid.size() * 2);
    static constexpr char digits[] = "0123456789abcdef";
    for (auto b : info.kid) {
        hex.push_back(digits[(b >> 4) & 0xF]);
        hex.push_back(digits[b & 0xF]);
    }
    gp.kid = hex;

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, PubkeyWithMismatchedKid_Fails) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem", key);
    gp.signerName = "S";
    gp.kid = std::string(96, 'a');

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, IdentityOnly_AllThreeSet_Success) {
    auto gp = base_params();
    gp.signerName = "Identity-Only Signer";
    gp.ownerName  = "Identity-Only Owner";
    gp.kid        = kValidKidHex;

    ASSERT_EQ(run_generate(gp), ExitCode::Success);

    auto outer = load_ctx(gp.outFile);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    cbor_item_t* ctx = tag_item_view(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    cbor_item_t* x5chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(x5chain, nullptr);
    ASSERT_TRUE(cbor_isa_string(x5chain));
    EXPECT_EQ(read_tstr(x5chain),
              std::string(constants::kX5ChainDeferredMarker));
}

TEST_F(SignerResolutionTest, IdentityOnly_MissingKid_Fails) {
    auto gp = base_params();
    gp.signerName = "S";
    gp.ownerName  = "O";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, IdentityOnly_MissingSignerName_Fails) {
    auto gp = base_params();
    gp.signerName = "";
    gp.ownerName  = "O";
    gp.kid        = kValidKidHex;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyOnly_CtxHasDeferredMarker) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem", key);
    gp.signerName = "S";

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    cbor_item_t* ctx = tag_item_view(outer.get());
    cbor_item_t* x5chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(x5chain, nullptr);
    ASSERT_TRUE(cbor_isa_string(x5chain));
    EXPECT_EQ(read_tstr(x5chain),
              std::string(constants::kX5ChainDeferredMarker));
}

TEST_F(SignerResolutionTest, X5chain_LeafOnly_EmbedsInCtx) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain("leaf.pem", std::string("Leaf"), key);

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    EXPECT_EQ(cbor_tag_value(outer.get()), constants::kPoeCtxTag);
    cbor_item_t* ctx = tag_item_view(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    EXPECT_EQ(cbor_map_size(ctx), 5u);
    auto* chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(chain, nullptr);
    ASSERT_TRUE(cbor_isa_array(chain));
    EXPECT_EQ(cbor_array_size(chain), 1u);
}

TEST_F(SignerResolutionTest, X5chain_ThreeCerts_EmbedsAllInCtx) {
    auto gp = base_params();
    gp.signerName  = "S";
    gp.x5chainFile = write_three_cert_chain("chain.pem");

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    cbor_item_t* ctx = tag_item_view(outer.get());
    EXPECT_EQ(cbor_map_size(ctx), 5u);
    auto* chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(chain, nullptr);
    ASSERT_TRUE(cbor_isa_array(chain));
    EXPECT_EQ(cbor_array_size(chain), 3u);
}

TEST_F(SignerResolutionTest, ExplicitKidAndX5chain_Mismatch_Fails) {
    auto gp = base_params();
    gp.signerName  = "S";
    gp.x5chainFile = write_three_cert_chain("chain.pem");
    gp.kid         = std::string(96, 'a');
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, RimValidityFitsInChain_NoWarnNoError) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile     = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.lifetimeDays    = 0;
    gp.lifetimeDaysSet = false;
    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, RimValidityDisjointFromChain_Refuses) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.notBefore   = "2020-01-01";
    gp.notAfter    = "2020-12-31";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, RimValidityExceedsChain_AllowFalseRefuses) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.allowValidityExceedsChain = false;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, RimValidityExceedsChain_AllowTrueWarnsButSucceeds) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.allowValidityExceedsChain = true;

    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(cerrSink.rdbuf()));
    const auto rc = run_generate(gp);
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(cerrSink.str().find("[WARN] rim-validity"),
              std::string::npos);
}

TEST_F(SignerResolutionTest, DebugCnLeaf_EmitsOneShotWarnSuccess) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("[DEBUG] Test Leaf"), key);

    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(cerrSink.rdbuf()));
    const auto rc = run_generate(gp);
    EXPECT_EQ(rc, ExitCode::Success);
    const std::string out = cerrSink.str();
    EXPECT_NE(out.find("[DEBUG]"),     std::string::npos);
    EXPECT_NE(out.find("not suitable"), std::string::npos);
}

TEST_F(SignerResolutionTest, NonDebugCnLeaf_NoDebugWarn) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Production Signing CA"), key);

    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(cerrSink.rdbuf()));
    const auto rc = run_generate(gp);
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_EQ(cerrSink.str().find("not suitable for production"),
              std::string::npos);
}

TEST_F(SignerResolutionTest, RefreshUri_PiidTokenReplaced_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.signerName  = "S";
    gp.refreshUri  = "https://example.com/{PIID}/refresh";

    ASSERT_EQ(run_generate(gp), ExitCode::Success);

    auto outer = load_ctx(gp.outFile);
    cbor_item_t* ctx = tag_item_view(outer.get());
    cbor_item_t* prot_bstr = map_lookup_uint(ctx, constants::kCtxKeyProtected);
    ASSERT_NE(prot_bstr, nullptr);
    cbor_load_result lr{};
    CborLoaded prot(cbor_load(cbor_bytestring_handle(prot_bstr),
                              cbor_bytestring_length(prot_bstr), &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    cbor_item_t* refresh = map_lookup_tstr(prot.get(), "tee.refresh-uri");
    ASSERT_NE(refresh, nullptr);
    ASSERT_TRUE(cbor_isa_tag(refresh));
    cbor_item_t* uri_str = tag_item_view(refresh);
    ASSERT_TRUE(cbor_isa_string(uri_str));
    const std::string emitted = read_tstr(uri_str);
    EXPECT_EQ(emitted,
              "https://example.com/AABBCCDDEEFF00112233445566778899/refresh");
    EXPECT_EQ(emitted.find("{PIID}"), std::string::npos);
}

TEST_F(SignerResolutionTest, RefreshUri_NoTokenLeftAsIs) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.signerName  = "S";
    gp.refreshUri  = "https://example.com/plain";

    ASSERT_EQ(run_generate(gp), ExitCode::Success);

    auto outer = load_ctx(gp.outFile);
    cbor_item_t* ctx = tag_item_view(outer.get());
    cbor_item_t* prot_bstr = map_lookup_uint(ctx, constants::kCtxKeyProtected);
    cbor_load_result lr{};
    CborLoaded prot(cbor_load(cbor_bytestring_handle(prot_bstr),
                              cbor_bytestring_length(prot_bstr), &lr));
    cbor_item_t* refresh = map_lookup_tstr(prot.get(), "tee.refresh-uri");
    cbor_item_t* uri_str = tag_item_view(refresh);
    EXPECT_EQ(read_tstr(uri_str), "https://example.com/plain");
}

TEST_F(SignerResolutionTest, RefreshUri_NotAbsolute_Fails) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.signerName  = "S";
    gp.refreshUri  = "not a uri";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, SuccessSummary_AlwaysEmittedRegardlessOfVerbose) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.x5chainFile = write_single_cert_chain(
        "leaf.pem", std::string("Leaf"), key);
    gp.signerName  = "Summary-Signer";
    gp.verbose     = false;

    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(cerrSink.rdbuf()));
    const auto rc = run_generate(gp);
    ASSERT_EQ(rc, ExitCode::Success);
    const std::string out = cerrSink.str();
    EXPECT_NE(out.find("[OK] generate"), std::string::npos);
    EXPECT_NE(out.find("signer-name"),   std::string::npos);
    EXPECT_NE(out.find("owner-name"),    std::string::npos);
    EXPECT_NE(out.find("kid"),           std::string::npos);
    EXPECT_NE(out.find("piid"),          std::string::npos);
    EXPECT_NE(out.find("not-before"),    std::string::npos);
    EXPECT_NE(out.find("not-after"),     std::string::npos);
    EXPECT_NE(out.find("AABBCCDDEEFF00112233445566778899"),
              std::string::npos);
}
