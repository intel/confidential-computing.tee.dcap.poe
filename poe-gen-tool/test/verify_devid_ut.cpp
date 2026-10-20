/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/verify_devid.h"
#include "constants.h"
#include "file_utils.h"
#include "poe_tool_test_helpers.h"
#include "scoped_env_var.h"
#include "temp_dir.h"
#include "test_data_loader.h"
#include "utils.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <array>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <variant>

int poe_tool_original_main_unused(int argc, const char* argv[]);

namespace intel::dcap::poe::gen {

namespace {

using OrderedJson = nlohmann::ordered_json;

constexpr const char* NO_TRUST_VERIFICATION_WARNINGS_ENV = "POE_NO_TRUST_VERIFICATION_WARNINGS";
constexpr std::string_view PCM_DEVICE_ID = "00112233445566778899AABBCCDDEEFF";

[[nodiscard]] std::string expected_pcm_warnings(bool trust_anchor_supplied) {
    std::string expected{

        "[WARN] PCM validated without checking certificate revocation status; use the standalone X.509 toolset for "
        "complete trust verification\n"};
    if (!trust_anchor_supplied) {
        expected += "[WARN] PCM signing chain not anchored - supply --pcm-trust-anchor or anchor externally\n";
    }
    return expected;
}

void expect_input_error(std::initializer_list<const char*> args) {
    auto result = runParse(args);
    ASSERT_TRUE(std::holds_alternative<ExitCode>(result));
    EXPECT_EQ(std::get<ExitCode>(result), ExitCode::Input);
}

struct RunCapture {
    ExitCode code;
    std::string stdout_text;
    std::string stderr_text;
};

RunCapture run_captured(const VerifyDevidParams& params) {
    std::ostringstream stdout_sink;
    std::ostringstream stderr_sink;
    StreamRestoreGuard guard(std::cout.rdbuf(stdout_sink.rdbuf()), std::cerr.rdbuf(stderr_sink.rdbuf()));
    const auto code = run_verify_devid(params);
    return RunCapture{code, stdout_sink.str(), stderr_sink.str()};
}

ExitCode run_silently(const VerifyDevidParams& params) {
    return run_captured(params).code;
}

class VerifyDevidRunTest : public ::testing::Test {
protected:
    test::TempDir tmpDir;
    test::ScopedEnvVar trust_warning_env{NO_TRUST_VERIFICATION_WARNINGS_ENV, std::nullopt};

    std::string write_config(const std::string& contents, const std::string& name = "poe-gen-tool.cfg") {
        const auto path = tmpDir / name;
        shared::write_file(path, contents);
        return path.string();
    }

    std::string write_input(const std::string& contents, const std::string& name = "identifiers.json") {
        const auto path = tmpDir / name;
        shared::write_file(path, contents);
        return path.string();
    }

    VerifyDevidParams params_with_config(const std::string& contents) {
        VerifyDevidParams params;
        params.inputFile  = write_input("malformed");
        params.config = write_config(contents);
        return params;
    }

    VerifyDevidParams valid_identifiers_params(std::string_view piid = "aabbccddeeff00112233445566778899") {
        std::string input = "{\"syntaxVersion\":1,\"platformInstanceId\":\"";
        input += piid;
        input += "\",\"deviceIds\":[\"00112233445566778899aabbccddeeff\"]}";

        VerifyDevidParams params;
        params.inputFile  = write_input(input);
        params.config = write_config("config-schema-version: 1\n");
        return params;
    }

    std::string write_valid_signed_pcm(const std::string& name = "pcm.json") {
        const auto body = test::load_test_data("pcm.authenticity.body.default.json");
        const OrderedJson document{
            {"platformComposition", OrderedJson::parse(shared::bytes_as_string(body))},
            {"signature", test::load_test_data_lines("pcm.authenticity.signature.default.leaf_p384.hex").at(0)},
            {"issuerCertificateChain", test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64")},
        };

        const auto path = tmpDir / name;
        shared::write_file(path, document.dump());
        return path.string();
    }

    VerifyDevidParams valid_signed_pcm_params() {
        VerifyDevidParams params;
        params.inputFile = write_valid_signed_pcm();
        params.type      = VerifyDevidInputType::kPcm;
        params.config    = write_config("config-schema-version: 1\n");
        return params;
    }
};

}  // namespace

TEST(VerifyDevidParseTest, Help_ReturnsZero) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(result));
    EXPECT_EQ(std::get<ExitCode>(result), ExitCode::Success);
}

TEST(VerifyDevidParseTest, InputOnly_UsesDefaults) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "identifiers.json"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    const auto& opts = std::get<ParsedOptions>(result);

    EXPECT_EQ(opts.command, Command::kVerifyDevid);
    EXPECT_EQ(opts.fileName, "identifiers.json");
    EXPECT_EQ(opts.verifyDevid.type, VerifyDevidInputType::kAuto);
    EXPECT_FALSE(opts.verifyDevid.configFile.has_value());
    EXPECT_FALSE(opts.verifyDevid.trustedDevidProvider.has_value());
    EXPECT_FALSE(opts.verifyDevid.trustedDevidProviderTimeout.has_value());
    EXPECT_FALSE(opts.verifyDevid.pcmTrustAnchor.has_value());
    EXPECT_FALSE(opts.verifyDevid.outFile.has_value());
    EXPECT_FALSE(opts.verbFlag);
}

TEST(VerifyDevidParseTest, AllOptions_AreParsed) {
    auto result = runParse({
        "poe-gen-tool",
        "verify-devid",
        "--type=identifiers",
        "--config",
        "verify.yml",
        "--trusted-devid-provider",
        "file:inventory",
        "--trusted-devid-provider-timeout=17",
        "--pcm-trust-anchor",
        "anchor.pem",
        "--out",
        "result.json",
        "identifiers.json",
    });
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    const auto& opts = std::get<ParsedOptions>(result);

    EXPECT_EQ(opts.verifyDevid.type, VerifyDevidInputType::kIdentifiers);
    ASSERT_TRUE(opts.verifyDevid.configFile.has_value());
    EXPECT_EQ(*opts.verifyDevid.configFile, "verify.yml");
    ASSERT_TRUE(opts.verifyDevid.trustedDevidProvider.has_value());
    EXPECT_EQ(*opts.verifyDevid.trustedDevidProvider, "file:inventory");
    ASSERT_TRUE(opts.verifyDevid.trustedDevidProviderTimeout.has_value());
    EXPECT_EQ(*opts.verifyDevid.trustedDevidProviderTimeout, 17);
    ASSERT_TRUE(opts.verifyDevid.pcmTrustAnchor.has_value());
    EXPECT_EQ(*opts.verifyDevid.pcmTrustAnchor, "anchor.pem");
    ASSERT_TRUE(opts.verifyDevid.outFile.has_value());
    EXPECT_EQ(*opts.verifyDevid.outFile, "result.json");
    EXPECT_EQ(opts.fileName, "identifiers.json");
}

TEST(VerifyDevidParseTest, TypeShortAlias_IsAccepted) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "-t", "identifiers", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_EQ(std::get<ParsedOptions>(result).verifyDevid.type, VerifyDevidInputType::kIdentifiers);
}

TEST(VerifyDevidParseTest, ConfigShortAlias_IsAccepted) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "-c", "verify.yml", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_EQ(std::get<ParsedOptions>(result).verifyDevid.configFile, "verify.yml");
}

TEST(VerifyDevidParseTest, OutputShortAlias_IsAccepted) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "-o", "result.json", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    const auto& opts = std::get<ParsedOptions>(result);
    ASSERT_TRUE(opts.verifyDevid.outFile.has_value());
    EXPECT_EQ(*opts.verifyDevid.outFile, "result.json");
}

TEST(VerifyDevidParseTest, IdentifiersType_IsAccepted) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "--type", "identifiers", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_EQ(std::get<ParsedOptions>(result).verifyDevid.type, VerifyDevidInputType::kIdentifiers);
}

TEST(VerifyDevidParseTest, PcmType_IsAccepted) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "--type=pcm", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_EQ(std::get<ParsedOptions>(result).verifyDevid.type, VerifyDevidInputType::kPcm);
}

TEST(VerifyDevidParseTest, VerboseBeforeCommand_IsPropagated) {
    auto result = runParse({"poe-gen-tool", "--verbose", "verify-devid", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_TRUE(std::get<ParsedOptions>(result).verbFlag);
}

TEST(VerifyDevidParseTest, VerboseAfterCommand_IsPropagated) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "--verbose", "input"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    EXPECT_TRUE(std::get<ParsedOptions>(result).verbFlag);
}

TEST(VerifyDevidParseTest, DashPaths_AreOrdinaryStrings) {
    auto result = runParse({"poe-gen-tool", "verify-devid", "--out", "-", "-"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(result));
    const auto& opts = std::get<ParsedOptions>(result);

    EXPECT_EQ(opts.fileName, "-");
    ASSERT_TRUE(opts.verifyDevid.outFile.has_value());
    EXPECT_EQ(*opts.verifyDevid.outFile, "-");
}

TEST(VerifyDevidParseTest, MissingInputPath_ReturnsError) {
    expect_input_error({"poe-gen-tool", "verify-devid"});
}

TEST(VerifyDevidParseTest, ExtraInputPath_ReturnsError) {
    expect_input_error({"poe-gen-tool", "verify-devid", "first", "second"});
}

TEST(VerifyDevidParseTest, InvalidType_ReturnsError) {
    expect_input_error({"poe-gen-tool", "verify-devid", "--type", "pm", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--type", "auto", "input"});
}

TEST(VerifyDevidParseTest, DuplicateOptions_ReturnError) {
    expect_input_error({"poe-gen-tool", "verify-devid", "--type", "identifiers", "--type", "pcm", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--config", "a", "--config", "b", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--trusted-devid-provider", "file:a",
                        "--trusted-devid-provider", "file:b", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--trusted-devid-provider-timeout", "1",
                        "--trusted-devid-provider-timeout", "2", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--pcm-trust-anchor", "a", "--pcm-trust-anchor", "b", "input"});
    expect_input_error({"poe-gen-tool", "verify-devid", "--out", "a", "--out", "b", "input"});
}

TEST(VerifyDevidParseTest, NonIntegerTimeout_ReturnsError) {
    expect_input_error({"poe-gen-tool", "verify-devid", "--trusted-devid-provider-timeout", "not-an-integer", "input"});
}

TEST_F(VerifyDevidRunTest, IdentifiersAtSizeLimit_ReturnsInputWithoutOutput) {
    auto params = valid_identifiers_params();
    const std::string prefix =
        R"({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899","deviceIds":["00112233445566778899aabbccddeeff"],"padding":")";
    const std::string suffix = R"("})";
    const auto padding_size  = constants::kMaxIdentifiersJsonBytes - prefix.size() - suffix.size();
    shared::write_file(params.inputFile, prefix + std::string(padding_size, 'x') + suffix);
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("trusted device-ID provider is required"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, IdentifiersOverSizeLimit_ReturnsInputWithoutOutput) {
    auto params = valid_identifiers_params();
    const std::string prefix =
        R"({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899","deviceIds":["00112233445566778899aabbccddeeff"],"padding":")";
    const std::string suffix = R"("})";
    const auto padding_size  = constants::kMaxIdentifiersJsonBytes - prefix.size() - suffix.size() + 1;
    shared::write_file(params.inputFile, prefix + std::string(padding_size, 'x') + suffix);
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("file exceeds the size limit"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, AutoDetectedUnknownShape_ReturnsInputWithoutOutput) {
    auto params = valid_identifiers_params();
    shared::write_file(params.inputFile, "{malformed");
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("unable to classify input as PCM or identifiers"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, AutoDetectedMalformedPcm_ReturnsInputWithoutOutput) {
    auto params = valid_identifiers_params();
    shared::write_file(params.inputFile, R"json({"platformComposition":{}})json");
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("missing required PCM member 'signature'"), std::string::npos);
    EXPECT_EQ(run.stderr_text.find("[WARN]"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, AutoDetectedHybridShape_ReturnsInputWithoutOutput) {
    auto params = valid_identifiers_params();
    shared::write_file(params.inputFile,
                       R"json({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899",)json"
                       R"json("deviceIds":["00112233445566778899aabbccddeeff"],"platformComposition":{}})json");
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("unable to classify input as PCM or identifiers"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ExplicitIdentifiersType_ParsesHybridInputAsIdentifiers) {
    auto params = valid_identifiers_params();
    params.type = VerifyDevidInputType::kIdentifiers;
    shared::write_file(params.inputFile,
                       R"json({"syntaxVersion":1,"platformInstanceId":"aabbccddeeff00112233445566778899",)json"
                       R"json("deviceIds":["00112233445566778899aabbccddeeff"],"platformComposition":{}})json");
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("trusted device-ID provider is required"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ExplicitPcmType_ParsesUsingPcmParser) {
    auto params                 = valid_identifiers_params();
    params.type                 = VerifyDevidInputType::kPcm;
    params.trustedDevidProvider = "file:inventory";
    const auto output           = tmpDir / "result.json";
    params.outFile              = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("missing required PCM member 'platformComposition'"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, IdentifiersType_IsAcceptedAndMissingProviderIsInputFailure) {
    auto params       = valid_identifiers_params();
    params.type       = VerifyDevidInputType::kIdentifiers;
    const auto output = tmpDir / "result.json";
    params.outFile    = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find("trusted device-ID provider is required"), std::string::npos);
    EXPECT_EQ(run.stderr_text.find("[WARN]"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ValidSignedPcmWithoutTrustAnchorEmitsExactWarningsAndPublishesOutput) {
    const auto run = run_captured(valid_signed_pcm_params());

    EXPECT_EQ(run.code, ExitCode::Success);
    EXPECT_EQ(run.stderr_text, expected_pcm_warnings(/*trust_anchor_supplied=*/false));
    ASSERT_FALSE(run.stdout_text.empty());

    const auto output = OrderedJson::parse(run.stdout_text);
    EXPECT_EQ(output.at("platformInstanceId"), "AABBCCDDEEFF00112233445566778899");
    EXPECT_EQ(output.at("deviceIds"), OrderedJson::array({"00112233445566778899AABBCCDDEEFF"}));

    const auto& verification = output.at("deviceIdProvenanceVerification");
    EXPECT_EQ(verification.at("result"), "unverified");
    EXPECT_EQ(verification.at("checks").at("sourceAuthenticity").at("outcome"), "pass");
    EXPECT_EQ(
        verification.at("checks").at("sourceAuthenticity").at("signingCertChainPem"),
        shared::bytes_as_string(test::load_test_data("pcm.authenticity.valid.leaf_root.expected.pem")));
    EXPECT_FALSE(verification.at("checks").at("sourceAuthenticity").at("certChainAnchorVerified").get<bool>());
}

TEST_F(VerifyDevidRunTest, ValidSignedPcmWithTrustAnchorEmitsOnlyRevocationWarning) {
    auto params = valid_signed_pcm_params();
    params.pcmTrustAnchor =
        test::copy_test_data("cert.authenticity.anchor.alternate.p384.pem", tmpDir / "pcm-anchor.pem").string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Success);
    EXPECT_EQ(run.stderr_text, expected_pcm_warnings(/*trust_anchor_supplied=*/true));
    ASSERT_FALSE(run.stdout_text.empty());

    const auto output = OrderedJson::parse(run.stdout_text);
    const auto& source_authenticity = output.at("deviceIdProvenanceVerification").at("checks").at("sourceAuthenticity");
    EXPECT_EQ(
        source_authenticity.at("signingCertChainPem"),
        shared::bytes_as_string(test::load_test_data("pcm.authenticity.valid.leaf_root.expected.pem")));
    EXPECT_TRUE(source_authenticity.at("certChainAnchorVerified").get<bool>());
}

TEST_F(VerifyDevidRunTest, NonAnchoringPcmTrustAnchor_IsNamedAndWritesNoOutput) {
    auto params = valid_signed_pcm_params();
    const auto anchor_path =
        test::copy_test_data("cert.authenticity.anchor.different_key.p384.pem", tmpDir / "different-anchor.pem");
    params.pcmTrustAnchor = anchor_path.string();
    const auto output     = tmpDir / "result.json";
    params.outFile        = output.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_FALSE(std::filesystem::exists(output));
    EXPECT_NE(run.stderr_text.find(anchor_path.string()), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ValidSignedPcmWithProviderEmitsWarningsAndVerifiedResult) {
    auto params          = valid_signed_pcm_params();
    const auto inventory = tmpDir / "verified-inventory.txt";
    shared::write_file(inventory, std::string{PCM_DEVICE_ID} + "\n");
    params.trustedDevidProvider = "file:" + inventory.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Success);
    EXPECT_EQ(run.stderr_text, expected_pcm_warnings(/*trust_anchor_supplied=*/false));
    ASSERT_FALSE(run.stdout_text.empty());

    const auto output        = OrderedJson::parse(run.stdout_text);
    const auto& verification = output.at("deviceIdProvenanceVerification");
    EXPECT_EQ(verification.at("result"), "verified");
    EXPECT_EQ(verification.at("checks").at("sourceAuthenticity").at("revocation"), "manual");
    EXPECT_EQ(verification.at("checks").at("ownership").at("outcome"), "pass");
    EXPECT_EQ(verification.at("checks").at("ownership").at("mechanism"), "file");
}

TEST_F(VerifyDevidRunTest, ValidSignedPcmWithProviderSuppressesWarningsAndVerifiedResult) {
    const test::ScopedEnvVar suppress_warnings(NO_TRUST_VERIFICATION_WARNINGS_ENV, "1");
    auto params          = valid_signed_pcm_params();
    const auto inventory = tmpDir / "verified-inventory.txt";
    shared::write_file(inventory, std::string{PCM_DEVICE_ID} + "\n");
    params.trustedDevidProvider = "file:" + inventory.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Success);
    EXPECT_TRUE(run.stderr_text.empty());
    ASSERT_FALSE(run.stdout_text.empty());

    const auto output        = OrderedJson::parse(run.stdout_text);
    const auto& verification = output.at("deviceIdProvenanceVerification");
    EXPECT_EQ(verification.at("result"), "verified");
    EXPECT_EQ(verification.at("checks").at("sourceAuthenticity").at("revocation"), "manual");
    EXPECT_EQ(verification.at("checks").at("ownership").at("outcome"), "pass");
    EXPECT_EQ(verification.at("checks").at("ownership").at("mechanism"), "file");
}

TEST_F(VerifyDevidRunTest, RejectedSignedPcmWithTrustAnchorPreservesDiagnosticAndResult) {
    auto params          = valid_signed_pcm_params();
    const auto inventory = tmpDir / "rejected-inventory.txt";
    shared::write_file(inventory, "");
    params.trustedDevidProvider = "file:" + inventory.string();
    params.pcmTrustAnchor =
        test::copy_test_data("cert.authenticity.anchor.alternate.p384.pem", tmpDir / "pcm-anchor.pem").string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Policy);
    EXPECT_EQ(run.stderr_text, "[ERROR] Device ID not vouched for: " + std::string{PCM_DEVICE_ID} + "\n" +
                                   expected_pcm_warnings(/*trust_anchor_supplied=*/true));
    ASSERT_FALSE(run.stdout_text.empty());

    const auto output        = OrderedJson::parse(run.stdout_text);
    const auto& verification = output.at("deviceIdProvenanceVerification");
    EXPECT_EQ(verification.at("result"), "rejected");
    EXPECT_EQ(verification.at("checks").at("sourceAuthenticity").at("revocation"), "manual");
    EXPECT_EQ(verification.at("checks").at("ownership").at("outcome"), "fail");
    EXPECT_EQ(verification.at("checks").at("ownership").at("mechanism"), "file");
}

TEST_F(VerifyDevidRunTest, CompletedIdentifiersVerificationDoesNotEmitPcmWarnings) {
    auto params          = valid_identifiers_params();
    const auto inventory = tmpDir / "identifiers-inventory.txt";
    shared::write_file(inventory, "00112233445566778899AABBCCDDEEFF\n");
    params.trustedDevidProvider = "file:" + inventory.string();

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Success);
    EXPECT_TRUE(run.stderr_text.empty());
    const auto output = OrderedJson::parse(run.stdout_text);
    EXPECT_EQ(output.at("deviceIdProvenanceVerification").at("result"), "verified");
    EXPECT_EQ(output.at("deviceIdProvenanceVerification").at("checks").at("sourceAuthenticity").at("revocation"),
              "not-applicable");
}

TEST_F(VerifyDevidRunTest, PcmAnchor_IsIgnoredForIdentifiers) {
    auto params           = valid_identifiers_params();
    params.pcmTrustAnchor = "anchor.pem";

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_TRUE(run.stdout_text.empty());
    EXPECT_NE(run.stderr_text.find("PCM trust anchor is ignored"), std::string::npos);
    EXPECT_NE(run.stderr_text.find("trusted device-ID provider is required"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, MissingExplicitConfig_ReturnsInput) {
    const auto fallback_path = write_config("config-schema-version: [\n", "fallback.cfg");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", fallback_path);

    VerifyDevidParams params;
    params.inputFile  = "identifiers.json";
    params.config = (tmpDir / "missing.cfg").string();

    const auto run = run_captured(params);
    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_NE(run.stderr_text.find(std::get<std::string>(params.config)), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ExplicitEmptyConfig_DoesNotUseEnvironment) {
    const auto fallback_path = write_config("config-schema-version: 1\n", "fallback.cfg");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", fallback_path);

    auto params = valid_identifiers_params();
    params.config = std::string{};
    ASSERT_TRUE(std::holds_alternative<std::string>(params.config));
    EXPECT_TRUE(std::get<std::string>(params.config).empty());

    const auto run = run_captured(params);
    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_NE(run.stderr_text.find("config '' does not exist"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, ConfigSnapshot_PreventsReloadingChangedConfig) {
    auto params = valid_identifiers_params();
    ASSERT_TRUE(std::holds_alternative<std::string>(params.config));
    const auto config_path = std::get<std::string>(params.config);
    const auto snapshot = load_poe_config(config_path);
    shared::write_file(config_path, "config-schema-version: [\n");
    params.config = snapshot;

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_NE(run.stderr_text.find("trusted device-ID provider is required"), std::string::npos);
    EXPECT_EQ(run.stderr_text.find("Failed to load config"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, MalformedExplicitConfig_ReturnsInput) {
    const auto params = params_with_config("config-schema-version: [\n");

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

TEST_F(VerifyDevidRunTest, ExplicitConfigStatusError_ReturnsInput) {
    const auto config_loop = tmpDir / "config-loop";
    std::filesystem::create_symlink(config_loop.filename(), config_loop);
    VerifyDevidParams params;
    params.inputFile  = "identifiers.json";
    params.config = config_loop.string();

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

TEST_F(VerifyDevidRunTest, InvalidConfiguredOptionsCannotBeHiddenByCliOverrides) {
    auto params                 = params_with_config("config-schema-version: 1\n"
                                                     "verify-devid:\n"
                                                     "  trusted-devid-provider: script:relative/provider\n");
    params.trustedDevidProvider = "file:cli-inventory";

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

TEST_F(VerifyDevidRunTest, InvalidCliOptions_ReturnInput) {
    auto params                        = params_with_config("config-schema-version: 1\n");
    params.trustedDevidProvider        = "file:inventory";
    params.trustedDevidProviderTimeout = 5;

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

TEST_F(VerifyDevidRunTest, UnknownCliProviderScheme_ReturnsInputWithSupportedSchemes) {
    auto params                 = valid_identifiers_params();
    params.trustedDevidProvider = "vault:foo";

    const auto run = run_captured(params);

    EXPECT_EQ(run.code, ExitCode::Input);
    EXPECT_NE(run.stderr_text.find("unknown provider scheme 'vault'"), std::string::npos);
    EXPECT_NE(run.stderr_text.find("supported schemes: file, script"), std::string::npos);
}

TEST_F(VerifyDevidRunTest, EmptyCliAnchor_ReturnsInput) {
    auto params           = params_with_config("config-schema-version: 1\n");
    params.pcmTrustAnchor = "";

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

TEST_F(VerifyDevidRunTest, EnvironmentConfig_IsLoadedAndValidated) {
    const auto config_path = write_config("config-schema-version: 1\n"
                                          "verify-devid:\n"
                                          "  trusted-devid-provider: script:relative/provider\n");
    const test::ScopedEnvVar env("POE_GEN_TOOL_CONFIG", config_path);
    VerifyDevidParams params;
    params.inputFile = "identifiers.json";

    EXPECT_EQ(run_silently(params), ExitCode::Input);
}

}  // namespace intel::dcap::poe::gen
