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
#include <string>
#include <vector>

using namespace intel::tools::poe;

// A valid 96-hex-char kid (== 48 bytes == SHA-384 size).
static constexpr const char* kValidKidHex =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f";

// ── generate command — CLI parsing tests ──────────────────────────────────────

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
    EXPECT_TRUE(opts.generate.owner.empty());
}

TEST(GenerateParseTest, GenerateAllFlags_Parsed) {
    auto r = runParse({
        "poe-gen-tool", "generate",
        "--signer-name", "Intel Corp",
        "--owner",       "My Owner",
        "--kid",         "key-001",
        "--issue-date",  "2026-01-01",
        "--expiration-date", "2027-01-01",
        "--url",         "https://example.com/corim",
        "--out",         "out.cbor",
        "--config",      "custom.yml",
        "platform_identifiers.json"
    });
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,                  Command::kGenerate);
    EXPECT_EQ(opts.fileName,                 "platform_identifiers.json");
    EXPECT_EQ(opts.outFile,                  "out.cbor");
    EXPECT_EQ(opts.generate.signerName,      "Intel Corp");
    EXPECT_EQ(opts.generate.owner,           "My Owner");
    EXPECT_EQ(opts.generate.kid,             "key-001");
    EXPECT_EQ(opts.generate.issueDate,       "2026-01-01");
    EXPECT_EQ(opts.generate.expirationDate,  "2027-01-01");
    EXPECT_EQ(opts.generate.distributionUrl, "https://example.com/corim");
    EXPECT_EQ(opts.generate.configFile,      "custom.yml");
}

// ── poe_config loading tests ──────────────────────────────────────────────────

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

// Boundary: validity_days exactly at the upper limit must be accepted; one
// above it must throw. Pins the contract of constants::kMaxValidityDays.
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

// Field-type errors must surface as std::runtime_error (the documented
// contract), not as the raw YAML::TypedBadConversion that yaml-cpp throws
// out of Node::as<T>(). Callers (run_generate, scripted consumers) catch
// only std::runtime_error / std::exception.

TEST_F(ConfigTest, ValidityDaysNotInt_ThrowsRuntimeError) {
    writeConfig("signer_name: s\nowner: o\nkid: k\nvalidity_days: \"abc\"\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, SignerNameWrongType_ThrowsRuntimeError) {
    // A YAML sequence cannot be converted to std::string.
    writeConfig("signer_name: [a, b, c]\nowner: o\nkid: k\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

TEST_F(ConfigTest, DistributionUrlWrongType_ThrowsRuntimeError) {
    writeConfig("signer_name: s\nowner: o\nkid: k\n"
                "distribution_url: {nested: map}\n");
    EXPECT_THROW(load_poe_config(cfgPath.string()), std::runtime_error);
}

// ── run_generate integration tests ───────────────────────────────────────────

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

    // Write a minimal platform_identifiers.json (default: 16-byte legacy piid)
    std::string write_platform_ids(const std::string& piid = "aabbccddeeff00112233445566778899") {
        const auto path = (tmpDir / "platform_ids.json").string();
        std::ofstream f(path);
        f << "{\"syntaxVersion\":1,\"platformInstanceId\":\"" << piid << "\"}\n";
        return path;
    }

    // Write a JSON file with arbitrary contents (for malformed-input tests).
    std::string write_raw(const std::string& contents,
                          const std::string& fname = "platform_ids.json") {
        const auto path = (tmpDir / fname).string();
        std::ofstream f(path);
        f << contents;
        return path;
    }

    // Write a minimal config yaml with a spec-valid 96-hex kid.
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

    // Config only has owner+kid, no signer_name, no CLI override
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

// Explicit --config that points at a missing file must produce a clear error
// rather than silently falling back to defaults (which would surface as a
// misleading downstream "signer_name is required" message).
TEST_F(GenerateTest, ExplicitConfigNonexistent_ReturnsError) {
    const auto ids_path = write_platform_ids();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = (tmpDir / "typoed-poe-gen-tool.yml").string();  // does not exist
    gp.outFile    = (tmpDir / "out.cbor").string();
    // Even when the required fields are provided on the CLI, the bad
    // --config path itself must be rejected up-front.
    gp.signerName = "Sig";
    gp.owner      = "Own";
    gp.kid        = kValidKidHex;
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, CLIOverridesConfig) {
    const auto ids_path = write_platform_ids();
    // Config has minimal data; CLI should override signer and owner
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = out_path;
    gp.signerName = "CLI Signer";
    gp.owner      = "CLI Owner";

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

// ── New: spec-derived input validation ───────────────────────────────────────

TEST_F(GenerateTest, PiidWrongLength_ReturnsError) {
    // 24 hex chars = 12 bytes — neither 16 (legacy) nor 32 (CoEV).
    const auto ids_path = write_platform_ids("aabbccddeeff001122334455");
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, Piid32Bytes_CoEV_Accepted) {
    // 64 hex chars = 32 bytes = CoEV piid.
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
    const auto ids_path = write_platform_ids("aabbccddeeff001122334455667788");  // 30 chars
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
    // Config has kid="short", below 96 hex chars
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
    gp.inputFile      = ids_path;
    gp.configFile     = cfg_path;
    gp.outFile        = (tmpDir / "out.cbor").string();
    gp.issueDate      = "2027-01-01";
    gp.expirationDate = "2026-01-01";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, ExpirationEqualsIssue_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile      = ids_path;
    gp.configFile     = cfg_path;
    gp.outFile        = (tmpDir / "out.cbor").string();
    gp.issueDate      = "2026-01-01";
    gp.expirationDate = "2026-01-01";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(GenerateTest, InvalidIssueDate_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.issueDate  = "not-a-date";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

// ── parse_iso_date: reject calendar-invalid dates ────────────────────────────
//
// glibc's strptime accepts logically invalid fields (e.g. Feb 31, month 13)
// and timegm silently normalises them. parse_iso_date guards against this by
// round-tripping through gmtime_r and rejecting any mismatch.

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
    // Without the round-trip check this silently became 2026-03-03.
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
    // April has 30 days.
    EXPECT_THROW(parse_iso_date("2026-04-31"), std::invalid_argument);
}

TEST(ParseIsoDateTest, MalformedString_Throws) {
    EXPECT_THROW(parse_iso_date("not-a-date"), std::invalid_argument);
}

TEST(ParseIsoDateTest, TrailingGarbage_Throws) {
    EXPECT_THROW(parse_iso_date("2026-01-01garbage"), std::invalid_argument);
}

// Same end-to-end check via run_generate, to prove the user-visible CLI path
// also rejects Feb 31 (the exact example called out in review).
TEST_F(GenerateTest, IssueDateFeb31_ReturnsError) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    GenerateParams gp;
    gp.inputFile  = ids_path;
    gp.configFile = cfg_path;
    gp.outFile    = (tmpDir / "out.cbor").string();
    gp.issueDate  = "2026-02-31";
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

// ── Output shape validation (parses produced CBOR and checks spec keys) ──────

namespace {

// CborLoaded comes from cose_utils.h.

// Find map entry by integer key. Returns nullptr if not found.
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

// Find map entry by text-string key. Returns nullptr if not found.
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

}  // namespace

TEST_F(GenerateTest, OutputCbor_ShapeMatchesSpec) {
    const auto ids_path = write_platform_ids();  // 16-byte legacy piid
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    GenerateParams gp;
    gp.inputFile      = ids_path;
    gp.configFile     = cfg_path;
    gp.outFile        = out_path;
    gp.signerName     = "Spec Signer";
    gp.owner          = "Spec Owner";
    gp.distributionUrl = "https://example.com/d";
    gp.issueDate      = "2026-01-01";
    gp.expirationDate = "2027-01-01";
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
    cbor_item_t* ctx = cbor_tag_item(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    ASSERT_EQ(cbor_map_size(ctx), 4u);  // 1,2,3,4 (no x5chain in this test)

    // ── envelope: {1:syntax_ver, 2:tool_ver, 3:payload, 4:protected} ─────
    cbor_item_t* syntax_ver = map_lookup_uint(ctx, constants::kCtxKeySyntaxVersion);
    cbor_item_t* tool_ver   = map_lookup_uint(ctx, constants::kCtxKeyToolVersion);
    cbor_item_t* payload_bstr = map_lookup_uint(ctx, constants::kCtxKeyPayload);
    cbor_item_t* prot_bstr    = map_lookup_uint(ctx, constants::kCtxKeyProtected);
    ASSERT_NE(syntax_ver, nullptr);
    ASSERT_NE(tool_ver,   nullptr);
    ASSERT_NE(prot_bstr,  nullptr);
    ASSERT_NE(payload_bstr, nullptr);
    ASSERT_TRUE(cbor_isa_uint(syntax_ver));
    EXPECT_EQ(cbor_get_int(syntax_ver), constants::kCtxSyntaxVersion);
    ASSERT_TRUE(cbor_isa_string(tool_ver));
    const std::string tool_ver_str(
        reinterpret_cast<const char*>(cbor_string_handle(tool_ver)),
        cbor_string_length(tool_ver));
    EXPECT_EQ(tool_ver_str, std::string(constants::kToolVersion));
    ASSERT_TRUE(cbor_isa_bytestring(prot_bstr));
    ASSERT_TRUE(cbor_isa_bytestring(payload_bstr));

    // ── protected header: alg=-35, content-type, kid (48 B),
    //    CWT-Claims (/15) sole REQUIRED carrier, "tee.refresh-uri" optional ──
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
    EXPECT_EQ(cbor_bytestring_length(kid), 48u);  // SHA-384

    // CWT-Claims (/15) — direct CBOR map (NOT bstr-wrapped) per RFC 9597.
    // Profile populates only `iss` (=1); corim-meta (/8) MUST NOT be emitted.
    cbor_item_t* cwt = map_lookup_uint(prot.get(), 15);
    ASSERT_NE(cwt, nullptr);
    ASSERT_TRUE(cbor_isa_map(cwt));
    EXPECT_EQ(cbor_map_size(cwt), 1u);  // only iss
    cbor_item_t* iss = map_lookup_uint(cwt, 1);
    ASSERT_NE(iss, nullptr);
    ASSERT_TRUE(cbor_isa_string(iss));
    EXPECT_EQ(map_lookup_uint(prot.get(), 8), nullptr);  // legacy carrier absent

    // "tee.refresh-uri" (text label) → #6.32(tstr) URI.
    cbor_item_t* refresh = map_lookup_tstr(prot.get(), "tee.refresh-uri");
    ASSERT_NE(refresh, nullptr);
    ASSERT_TRUE(cbor_isa_tag(refresh));
    EXPECT_EQ(cbor_tag_value(refresh), 32u);
    cbor_item_t* refresh_uri = cbor_tag_item(refresh);
    ASSERT_TRUE(cbor_isa_string(refresh_uri));
    EXPECT_EQ(map_lookup_uint(prot.get(), 9), nullptr);  // legacy custom label absent

    // ── payload: tag 501 around CoRIM map ────────────────────────────────
    cbor_load_result lr3{};
    CborLoaded payload(cbor_load(cbor_bytestring_handle(payload_bstr),
                                 cbor_bytestring_length(payload_bstr), &lr3));
    ASSERT_EQ(lr3.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_tag(payload.get()));
    EXPECT_EQ(cbor_tag_value(payload.get()), 501u);
    cbor_item_t* corim = cbor_tag_item(payload.get());
    ASSERT_TRUE(cbor_isa_map(corim));
    EXPECT_EQ(cbor_map_size(corim), 4u);  // 0,1,3,4

    // corim-id (0): untagged bstr .size 16, UUIDv8 derived from
    // SHA-384 over #6.501(corim_map without /0).
    cbor_item_t* corim_id = map_lookup_uint(corim, 0);
    ASSERT_NE(corim_id, nullptr);
    ASSERT_TRUE(cbor_isa_bytestring(corim_id));
    ASSERT_EQ(cbor_bytestring_length(corim_id), 16u);
    const uint8_t* corim_uuid = cbor_bytestring_handle(corim_id);
    EXPECT_EQ(corim_uuid[6] & 0xF0u, 0x80u);  // UUIDv8 version
    EXPECT_EQ(corim_uuid[8] & 0xC0u, 0x80u);  // variant 10xx

    // profile (3): URI string "tag:intel.com,2026:tee.poe#1.0"
    cbor_item_t* prof = map_lookup_uint(corim, 3);
    ASSERT_NE(prof, nullptr);
    ASSERT_TRUE(cbor_isa_string(prof));
    const std::string prof_str(
        reinterpret_cast<const char*>(cbor_string_handle(prof)),
        cbor_string_length(prof));
    EXPECT_EQ(prof_str, "tag:intel.com,2026:tee.poe#1.0");

    // validity (4): {0: #6.1(uint), 1: #6.1(uint)} — epoch-uint per CDDL
    // prelude time = #6.1(number); rim-validity replaces RFC-3339 tdate.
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
    cbor_item_t* nb_val = cbor_tag_item(nb);
    cbor_item_t* na_val = cbor_tag_item(na);
    ASSERT_TRUE(cbor_isa_uint(nb_val));
    ASSERT_TRUE(cbor_isa_uint(na_val));
    const uint64_t nb_epoch = cbor_get_int(nb_val);
    const uint64_t na_epoch = cbor_get_int(na_val);
    // Sanity: not-after must follow not-before.
    EXPECT_GT(na_epoch, nb_epoch);
    // Plausibility: both timestamps are within a sane window around test wall-clock.
    EXPECT_GT(nb_epoch, 1'600'000'000u);   // > 2020-09-13
    EXPECT_LT(na_epoch, 4'000'000'000u);   // < 2096

    // tags (1): exactly one element, must be #6.506(bstr .cbor concise-mid-tag-map)
    cbor_item_t* tags = map_lookup_uint(corim, 1);
    ASSERT_NE(tags, nullptr);
    ASSERT_TRUE(cbor_isa_array(tags));
    ASSERT_EQ(cbor_array_size(tags), 1u);

    cbor_item_t* comid_tag = cbor_array_handle(tags)[0];
    ASSERT_TRUE(cbor_isa_tag(comid_tag));
    EXPECT_EQ(cbor_tag_value(comid_tag), 506u);  // tagged-concise-mid-tag
    cbor_item_t* comid_bstr = cbor_tag_item(comid_tag);
    ASSERT_TRUE(cbor_isa_bytestring(comid_bstr));

    cbor_load_result lr_comid{};
    CborLoaded comid_loaded(cbor_load(cbor_bytestring_handle(comid_bstr),
                                      cbor_bytestring_length(comid_bstr), &lr_comid));
    ASSERT_EQ(lr_comid.error.code, CBOR_ERR_NONE);
    cbor_item_t* comid = comid_loaded.get();
    ASSERT_TRUE(cbor_isa_map(comid));

    cbor_item_t* tag_identity = map_lookup_uint(comid, 1);
    ASSERT_NE(tag_identity, nullptr);
    ASSERT_TRUE(cbor_isa_map(tag_identity));
    EXPECT_EQ(cbor_map_size(tag_identity), 1u);  // tag-version/1 withdrawn
    cbor_item_t* tag_id = map_lookup_uint(tag_identity, 0);
    ASSERT_NE(tag_id, nullptr);
    // uuid-type = untagged bstr .size 16 (no #6.37 wrapper).
    ASSERT_TRUE(cbor_isa_bytestring(tag_id));
    ASSERT_EQ(cbor_bytestring_length(tag_id), 16u);
    const uint8_t* uuid = cbor_bytestring_handle(tag_id);
    EXPECT_EQ(uuid[6] & 0xF0u, 0x80u);  // RFC 9562 §5.8 UUIDv8 version
    EXPECT_EQ(uuid[8] & 0xC0u, 0x80u);  // variant 10xx
}

TEST_F(GenerateTest, OutputCbor_TagIdIsDeterministic) {
    // Spec mandates a single fixed UUID per profile. Two runs must produce
    // identical tag-identity bytes.
    const auto cfg_path = write_config();
    const auto ids_path = write_platform_ids();
    auto run_once = [&](const std::string& out_path) -> std::vector<uint8_t> {
        GenerateParams gp;
        gp.inputFile      = ids_path;
        gp.configFile     = cfg_path;
        gp.outFile        = out_path;
        gp.issueDate      = "2026-01-01";
        gp.expirationDate = "2027-01-01";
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
    ASSERT_EQ(a, b);  // deterministic output (no random UUID)
}

// ── Atomic write semantics ───────────────────────────────────────────────────

TEST_F(GenerateTest, OutputAtomicallyReplacesExistingFile) {
    const auto ids_path = write_platform_ids();
    const auto cfg_path = write_config();
    const auto out_path = (tmpDir / "out.cbor").string();

    // Pre-populate the destination with garbage; a successful run must
    // replace it (atomic rename), not append/leave the old content visible
    // mid-write.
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

    // First byte of any successful run is the CBOR major-type-6 (tag) lead
    // 0xDA, indicating a 4-byte tag value follows — the poe-ctx tag.
    std::ifstream ifs(out_path, std::ios::binary);
    char header[1] = {};
    ifs.read(header, 1);
    EXPECT_EQ(static_cast<uint8_t>(header[0]), 0xDAu);

    // The temp file must not be left behind.
    EXPECT_FALSE(std::filesystem::exists(out_path + ".tmp"));
}

TEST_F(GenerateTest, OutputCleansUpTempOnFailure) {
    // Make the rename fail by pointing --out at a path whose parent
    // directory does not exist. The .tmp file in that bogus dir is
    // un-createable too, so the failure happens at open(); the helper must
    // not leak a stale .tmp file in the working directory.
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

// ── --pubkey / --cert / --cert-chain resolution ──────────────────────────────
//
// Exercises the auto-derivation logic in run_generate that turns user-supplied
// PEM material into kid, signer name, and an optional x5chain embedded in ctx.

namespace {
namespace th = intel::tools::poe::test_helpers;
}  // namespace

class SignerResolutionTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    std::string idsPath;

    void SetUp() override {
        tmpDir = th::make_tmp_dir("poe_signer_res_ut");
        // Minimal valid platform_identifiers.json (16-byte piid).
        idsPath = (tmpDir / "ids.json").string();
        std::ofstream f(idsPath);
        f << R"({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899"})"
          << "\n";
    }
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    }

    // Write a fresh P-384 pubkey PEM. Returns the path and (out param) the key.
    std::string write_pubkey(const std::string& fname, th::PkeyPtr& outKey) {
        outKey = th::make_ec_key();
        const auto path = tmpDir / fname;
        th::write_pubkey_pem(outKey.get(), path);
        return path.string();
    }

    // Write a self-signed P-384 cert PEM (CN optional).
    std::string write_cert(const std::string& fname,
                           const std::optional<std::string>& cn,
                           th::PkeyPtr& outKey) {
        outKey = th::make_ec_key();
        auto cert = th::make_cert(cn, outKey.get());
        const auto path = tmpDir / fname;
        th::write_cert_pem(cert.get(), path);
        return path.string();
    }

    // Write a 3-cert chain leaf->intermediate->root (leaf first) under fname.
    // Returns the bundle path. All keys are P-384 so leaf passes ES384 check.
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
        // Truncate first by writing leaf, then append rest.
        th::write_cert_pem(leafCert.get(), path);
        th::append_cert_pem(path, intCert.get());
        th::append_cert_pem(path, rootCert.get());
        return path.string();
    }

    // Read produced ctx as parsed CBOR map. Returns nullopt on parse failure.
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
        // No configFile -> defaults; caller fills required fields explicitly.
        gp.owner     = "Test Owner";
        return gp;
    }
};

TEST_F(SignerResolutionTest, PubkeyOnly_AutoDerivesKid_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem", key);
    gp.signerName = "Explicit Signer";  // pubkey path can't supply CN

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
    EXPECT_GT(std::filesystem::file_size(gp.outFile), 0u);
}

TEST_F(SignerResolutionTest, CertWithCn_AutoDerivesSignerAndKid_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.certFile = write_cert("leaf.pem", std::string("Cert CN Signer"), key);
    // signerName intentionally left empty: must fall back to CN.

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, CertWithExplicitSignerName_OverridesCn_Success) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.certFile   = write_cert("leaf.pem", std::string("CN From Cert"), key);
    gp.signerName = "Override Signer";  // wins over CN

    EXPECT_EQ(run_generate(gp), ExitCode::Success);
}

TEST_F(SignerResolutionTest, CertWithoutCn_NoSignerName_Fails) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.certFile = write_cert("leaf_nocn.pem", std::nullopt, key);
    // No signerName and cert has no CN -> required check must fire.

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyAndCert_MutuallyExclusive_Fails) {
    th::PkeyPtr pk, ck;
    auto gp = base_params();
    gp.pubkeyFile = write_pubkey("pub.pem",  pk);
    gp.certFile   = write_cert  ("leaf.pem", std::string("X"), ck);
    gp.signerName = "Anything";

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, PubkeyWithMatchingKid_Success) {
    // Derive the expected kid through the public helper, then pass it back
    // in as --kid. Resolution must accept the agreement and use it.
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
    // Valid-format kid (96 hex chars / 48 bytes) but unrelated bytes.
    gp.kid = std::string(96, 'a');

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, NoPubkeyNoCert_NoKid_Fails) {
    auto gp = base_params();
    gp.signerName = "S";
    // No pubkey, no cert, no kid -> resolution can't synthesise one.
    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, CertChain_LeafOnly_EmbedsInCtx) {
    th::PkeyPtr key;
    auto gp = base_params();
    gp.certFile      = write_cert("leaf.pem", std::string("Leaf"), key);
    // Reuse leaf.pem itself as a 1-element chain (self-signed).
    gp.certChainFile = gp.certFile;

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    EXPECT_EQ(cbor_tag_value(outer.get()), constants::kPoeCtxTag);
    cbor_item_t* ctx = cbor_tag_item(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    EXPECT_EQ(cbor_map_size(ctx), 5u);  // 1,2,3,4,5
    auto* chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(chain, nullptr);
    ASSERT_TRUE(cbor_isa_array(chain));
    EXPECT_EQ(cbor_array_size(chain), 1u);
}

TEST_F(SignerResolutionTest, CertChain_ThreeCerts_EmbedsAllInCtx) {
    auto gp = base_params();
    // Chain-only: kid is derived from the leaf of the supplied bundle.
    gp.signerName    = "S";
    gp.certChainFile = write_three_cert_chain("chain.pem");

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    EXPECT_EQ(cbor_tag_value(outer.get()), constants::kPoeCtxTag);
    cbor_item_t* ctx = cbor_tag_item(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    EXPECT_EQ(cbor_map_size(ctx), 5u);
    auto* chain = map_lookup_uint(ctx, constants::kCtxKeyX5Chain);
    ASSERT_NE(chain, nullptr);
    ASSERT_TRUE(cbor_isa_array(chain));
    EXPECT_EQ(cbor_array_size(chain), 3u);
}

TEST_F(SignerResolutionTest, NoCertChain_CtxHasNoX5Chain) {
    // Without --cert-chain, the inner map has 4 entries (1..4) and no key 5.
    th::PkeyPtr key;
    auto gp = base_params();
    gp.certFile = write_cert("leaf.pem", std::string("Leaf"), key);

    ASSERT_EQ(run_generate(gp), ExitCode::Success);
    auto outer = load_ctx(gp.outFile);
    ASSERT_TRUE(cbor_isa_tag(outer.get()));
    EXPECT_EQ(cbor_tag_value(outer.get()), constants::kPoeCtxTag);
    cbor_item_t* ctx = cbor_tag_item(outer.get());
    ASSERT_TRUE(cbor_isa_map(ctx));
    EXPECT_EQ(cbor_map_size(ctx), 4u);
    EXPECT_EQ(map_lookup_uint(ctx, constants::kCtxKeyX5Chain), nullptr);
}

TEST_F(SignerResolutionTest, CertAndChain_KeyMismatch_Fails) {
    // --cert and --cert-chain commit to different keys: the leaf of the chain
    // does not match the signer cert. Must be rejected before writing ctx.
    th::PkeyPtr signerKey;
    auto gp = base_params();
    gp.signerName    = "S";
    gp.certFile      = write_cert("signer.pem", std::string("Signer"), signerKey);
    gp.certChainFile = write_three_cert_chain("chain.pem");

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}

TEST_F(SignerResolutionTest, ExplicitKidAndChain_Mismatch_Fails) {
    // Chain leaf kid is well-defined but the user pinned an unrelated --kid.
    auto gp = base_params();
    gp.signerName    = "S";
    gp.certChainFile = write_three_cert_chain("chain.pem");
    gp.kid           = std::string(96, 'a');

    EXPECT_EQ(run_generate(gp), ExitCode::Input);
}
