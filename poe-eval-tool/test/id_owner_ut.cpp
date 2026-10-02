/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/id_owner.h"

#include "exit_code.h"
#include "format.h"
#include "logging.h"
#include "rfc3339.h"
#include "scoped_env_var.h"
#include "temp_dir.h"
#include "test_data_loader.h"
#include "file_utils.h"

#include <gtest/gtest.h>

#include <nlohmann/json.hpp>

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::eval {

namespace {

constexpr std::string_view DEFAULT_VERIFICATION_TIMESTAMP = "2026-07-22T00:00:00Z";

struct RunOptions {
    std::string poe;
    std::string quote;
    std::optional<std::string> trustAnchor;
    std::optional<std::string> verificationTimestamp;
    std::optional<std::string> certOut;
    bool noChainOut = false;
    bool json       = true;
    std::optional<std::string> config;
    bool noCheckKid           = false;
    bool cliVerbosityExplicit = false;
};

struct RunResult {
    ExitCode exitCode;
    std::string stdoutText;
    std::string stderrText;
    nlohmann::json jsonOutput;
};

struct ExpectedData {
    std::string signingCertChainPem;
    std::string rootFingerprint;
    std::string ownerName;
    std::string signerName;
    std::string platformInstanceId;
    std::string endorsementNotBefore;
    std::string endorsementNotAfter;
    std::string effectiveNotBefore;
    std::string effectiveNotAfter;
    std::string verificationTimestamp;
};

[[nodiscard]] RunOptions make_run_options(const std::string& poe, const std::string& quote) {
    RunOptions options{};
    options.poe                   = poe;
    options.quote                 = quote;
    options.verificationTimestamp = std::string{DEFAULT_VERIFICATION_TIMESTAMP};
    return options;
}

[[nodiscard]] std::string load_test_data_as_string(std::string_view relative_path) {
    const auto data = test::load_test_data(relative_path);
    return std::string(reinterpret_cast<const char*>(data.data()), data.size());
}

class IdOwnerTest : public ::testing::Test {
protected:
    test::TempDir tmp_dir;
    std::string well_formed_poe_path;
    std::string matched_kid_poe_path;
    std::string mismatch_piid_poe_path;
    std::string quote_path;
    ExpectedData expected_data;
    std::optional<test::ScopedEnvVar> config_env;
    test::ScopedEnvVar trust_warning_env{"POE_NO_TRUST_VERIFICATION_WARNINGS", std::nullopt};
    test::ScopedEnvVar backward_compat_warning_env{"POE_NO_BACKWARD_COMPAT_WARNINGS", std::nullopt};

    void SetUp() override {
        shared::set_verbosity_level(shared::LogLevel::kWarn);

        well_formed_poe_path =
            test::copy_test_data("corim.well_formed.signed.cbor", tmp_dir / "corim.well_formed.signed.cbor").string();
        matched_kid_poe_path =
            test::copy_test_data("corim.matched_kid.signed.cbor", tmp_dir / "corim.matched_kid.signed.cbor").string();
        mismatch_piid_poe_path =
            test::copy_test_data("corim.mismatch_piid.signed.cbor", tmp_dir / "corim.mismatch_piid.signed.cbor")
                .string();
        quote_path    = test::copy_test_data("quote.sgx_v3.dat", tmp_dir / "quote.sgx_v3.dat").string();
        expected_data = ExpectedData{
            .signingCertChainPem   = load_test_data_as_string("corim.well_formed.signing_chain.pem"),
            .rootFingerprint       = "D31B5F3A3CC5BF5D250A5B451F708F9C813DF6EF16D07CC648C1C853F288F18E",
            .ownerName             = "Intel POE Test Owner",
            .signerName            = "Intel POE Test Signer",
            .platformInstanceId    = "0102030405060708090A0B0C0D0E0F10",
            .endorsementNotBefore  = "2024-01-01T00:00:00Z",
            .endorsementNotAfter   = "2030-01-01T00:00:00Z",
            .effectiveNotBefore    = "2026-07-09T13:18:08Z",
            .effectiveNotAfter     = "2030-01-01T00:00:00Z",
            .verificationTimestamp = std::string{DEFAULT_VERIFICATION_TIMESTAMP},
        };

        const std::string no_trust_config = write("no-trust-anchor.yml", "config-schema-version: 1\n");
        config_env.emplace("POE_EVAL_TOOL_CONFIG", no_trust_config);
    }

    void TearDown() override { shared::set_verbosity_level(shared::LogLevel::kNone); }

    [[nodiscard]] std::string write(const std::string& name, const std::string& text) const {
        const std::filesystem::path path = tmp_dir / name;
        shared::write_file(path, text);
        return path.string();
    }

    [[nodiscard]] RunResult run_json(const RunOptions& options) const {
        testing::internal::CaptureStdout();
        testing::internal::CaptureStderr();
        const ExitCode exit_code = run_id_owner(
            options.poe, options.quote, options.trustAnchor, options.verificationTimestamp, options.certOut,
            options.noChainOut, options.json, options.config, options.noCheckKid, options.cliVerbosityExplicit);
        const std::string stdout_text = testing::internal::GetCapturedStdout();
        const std::string stderr_text = testing::internal::GetCapturedStderr();
        RunResult result{
            .exitCode   = exit_code,
            .stdoutText = stdout_text,
            .stderrText = stderr_text,
            .jsonOutput = nlohmann::json::parse(stdout_text),
        };
        return result;
    }

    void expect_expected_output(const RunResult& result, bool expected_anchor, bool expected_chain) const {
        EXPECT_EQ(result.jsonOutput.at("status").get<std::string>(), "ok");
        EXPECT_EQ(result.jsonOutput.at("ownerName").get<std::string>(), expected_data.ownerName);
        EXPECT_EQ(result.jsonOutput.at("signerName").get<std::string>(), expected_data.signerName);
        EXPECT_EQ(result.jsonOutput.at("platformInstanceId").get<std::string>(), expected_data.platformInstanceId);
        EXPECT_EQ(result.jsonOutput.at("endorsementNotBefore").get<std::string>(), expected_data.endorsementNotBefore);
        EXPECT_EQ(result.jsonOutput.at("endorsementNotAfter").get<std::string>(), expected_data.endorsementNotAfter);
        EXPECT_EQ(result.jsonOutput.at("effectiveNotBefore").get<std::string>(), expected_data.effectiveNotBefore);
        EXPECT_EQ(result.jsonOutput.at("effectiveNotAfter").get<std::string>(), expected_data.effectiveNotAfter);
        EXPECT_EQ(result.jsonOutput.at("verificationTimestamp").get<std::string>(),
                  expected_data.verificationTimestamp);
        EXPECT_EQ(result.jsonOutput.at("certChainAnchorVerified").get<bool>(), expected_anchor);

        if (expected_chain) {
            ASSERT_TRUE(result.jsonOutput.contains("signingCertChainPem"));
            EXPECT_EQ(result.jsonOutput.at("signingCertChainPem").get<std::string>(),
                      expected_data.signingCertChainPem);
        } else {
            EXPECT_FALSE(result.jsonOutput.contains("signingCertChainPem"));
        }
    }
};

TEST_F(IdOwnerTest, ExplicitConfigBypassesEnvConfigAndUsesExplicitSettings) {
    const std::string env_config      = write("env-invalid.yml", R"(
config-schema-version: 1
unknown-top-key: "boom"
)");
    const std::string explicit_config = write("explicit-debug.yml", R"(
config-schema-version: 1
logging:
  verbosity: "debug"
)");

    const test::ScopedEnvVar env_config_scope("POE_EVAL_TOOL_CONFIG", env_config);

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.config         = explicit_config;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    EXPECT_EQ(result.jsonOutput.at("status"), "ok");
    EXPECT_NE(result.stderrText.find("[DEBUG]"), std::string::npos);
    EXPECT_EQ(result.stderrText.find("Invalid configuration file"), std::string::npos);
}

TEST_F(IdOwnerTest, EnvironmentConfigAppliesWhenNoExplicitConfig) {
    const std::string env_config = write("env-debug.yml", R"(
config-schema-version: 1
logging:
  verbosity: "debug"
)");

    const test::ScopedEnvVar env_config_scope("POE_EVAL_TOOL_CONFIG", env_config);

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    EXPECT_EQ(result.jsonOutput.at("status"), "ok");
    EXPECT_NE(result.stderrText.find("[DEBUG]"), std::string::npos);
}

TEST_F(IdOwnerTest, CliTrustAnchorOverridesConfigTrustAnchor) {
    const std::string config = write("config-anchor.yml", R"(
config-schema-version: 1
trust:
  poe-trust-anchor: "not-a-real-anchor"
)");

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.trustAnchor    = expected_data.rootFingerprint;
    options.config         = config;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/true, /*expected_chain=*/true);
}

TEST_F(IdOwnerTest, NoChainOutWithoutTrustAnchorReturnsInvalidArgument) {
    auto options = make_run_options((tmp_dir / "missing-poe.cbor").string(), (tmp_dir / "missing-quote.dat").string());
    options.noChainOut     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorInvalidArgument));
    EXPECT_NE(result.jsonOutput.at("message").get<std::string>().find("no-chain-out"), std::string::npos);
}

TEST_F(IdOwnerTest, EmptyPoeFileReturnsInvalidArgument) {
    const std::string empty_poe = write("empty-poe.cbor", "");
    auto options                = make_run_options(empty_poe, quote_path);

    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorInvalidArgument));
    EXPECT_NE(result.jsonOutput.at("message").get<std::string>().find("file is empty"), std::string::npos);
}

TEST_F(IdOwnerTest, EmptyQuoteFileReturnsInvalidArgument) {
    const std::string empty_quote = write("empty-quote.dat", "");
    auto options                  = make_run_options(well_formed_poe_path, empty_quote);

    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorInvalidArgument));
    EXPECT_NE(result.jsonOutput.at("message").get<std::string>().find("file is empty"), std::string::npos);
}

TEST_F(IdOwnerTest, NoChainOutWithCliTrustAnchorSucceedsAndOmitsChainFromJson) {
    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.trustAnchor    = expected_data.rootFingerprint;
    options.noChainOut     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/true, /*expected_chain=*/false);
}

TEST_F(IdOwnerTest, NoChainOutWithConfigTrustAnchorSucceedsAndOmitsChainFromJson) {
    const std::string config = write("config-anchor.yml", shared::format(R"(
config-schema-version: 1
trust:
  poe-trust-anchor: "{}"
)",
                                                                         expected_data.rootFingerprint));

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.config         = config;
    options.noChainOut     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/true, /*expected_chain=*/false);
}

TEST_F(IdOwnerTest, CliVerbosityExplicitPreventsConfigDebugOverride) {
    const std::string config = write("debug.yml", R"(
config-schema-version: 1
logging:
  verbosity: "debug"
)");

    auto options                 = make_run_options(well_formed_poe_path, quote_path);
    options.config               = config;
    options.cliVerbosityExplicit = true;
    const RunResult result       = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    EXPECT_EQ(result.stderrText.find("[DEBUG]"), std::string::npos);
}

TEST_F(IdOwnerTest, MissingExplicitConfigFileReturnsInvalidArgument) {
    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.config         = (tmp_dir / "missing.yml").string();
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorInvalidArgument));
    EXPECT_NE(result.jsonOutput.at("message").get<std::string>().find("not found"), std::string::npos);
}

TEST_F(IdOwnerTest, InvalidConfigFileReturnsInvalidArgument) {
    const std::string config = write("invalid.yml", R"(
config-schema-version: 2
logging:
  verbosity: "debug"
)");

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.config         = config;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorInvalidArgument));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorInvalidArgument));
    EXPECT_NE(result.jsonOutput.at("message").get<std::string>().find("Invalid configuration file"), std::string::npos);
}

TEST_F(IdOwnerTest, AnchoredRunEmitsRevocationWarning) {
    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.trustAnchor    = expected_data.rootFingerprint;
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/true, /*expected_chain=*/true);
    EXPECT_NE(result.stderrText.find("validated without checking certificate revocation status"), std::string::npos);
    EXPECT_NE(result.stderrText.find("POE_NO_TRUST_VERIFICATION_WARNINGS"), std::string::npos);
}

TEST_F(IdOwnerTest, AnchoredRunSuppressesRevocationWarningWhenEnvSet) {
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.trustAnchor    = expected_data.rootFingerprint;
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/true, /*expected_chain=*/true);
    EXPECT_EQ(result.stderrText.find("certificate revocation status"), std::string::npos);
}

TEST_F(IdOwnerTest, UnanchoredRunEmitsWarningByDefault) {
    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/false, /*expected_chain=*/true);
    EXPECT_NE(result.stderrText.find("cert chain not anchored"), std::string::npos);
    EXPECT_NE(result.stderrText.find("POE_NO_TRUST_VERIFICATION_WARNINGS"), std::string::npos);
}

TEST_F(IdOwnerTest, UnanchoredRunSuppressesWarningWhenEnvSet) {
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    expect_expected_output(result, /*expected_anchor=*/false, /*expected_chain=*/true);
    EXPECT_EQ(result.stderrText.find("cert chain not anchored"), std::string::npos);
}

TEST_F(IdOwnerTest, LegacyProfileVerificationFailureDoesNotWarn) {
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");
    const std::string legacy_poe_path =
        test::copy_test_data("corim.profile.bare_string.cbor", tmp_dir / "corim.profile.bare_string.cbor").string();

    auto options           = make_run_options(legacy_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    ASSERT_NE(result.exitCode, ExitCode::kSuccess);
    EXPECT_TRUE(result.stderrText.empty());
}

TEST_F(IdOwnerTest, LegacyProfileVerificationSucceedsAndWarnsOnce) {
    const std::string legacy_poe_path =
        test::copy_test_data("corim.profile.bare_string.signed.cbor", tmp_dir / "corim.profile.bare_string.signed.cbor")
            .string();
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");

    auto options           = make_run_options(legacy_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    ASSERT_EQ(result.exitCode, ExitCode::kSuccess) << result.stdoutText;
    EXPECT_NE(result.stderrText.find("POE_NO_BACKWARD_COMPAT_WARNINGS=1"), std::string::npos);
    EXPECT_NE(result.stderrText.find("legacy"), std::string::npos);
}

TEST_F(IdOwnerTest, LegacyProfileVerificationSucceedsWithoutWarningWhenSuppressed) {
    const test::ScopedEnvVar suppress_backward_compat_warnings("POE_NO_BACKWARD_COMPAT_WARNINGS", "1");
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");
    const std::string legacy_poe_path =
        test::copy_test_data("corim.profile.bare_string.signed.cbor", tmp_dir / "corim.profile.bare_string.signed.cbor")
            .string();
    auto options           = make_run_options(legacy_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    ASSERT_EQ(result.exitCode, ExitCode::kSuccess) << result.stdoutText;
    EXPECT_TRUE(result.stderrText.empty());
}

TEST_F(IdOwnerTest, TaggedProfileEmitsNoLegacyWarning) {
    const test::ScopedEnvVar suppress_trust_warnings("POE_NO_TRUST_VERIFICATION_WARNINGS", "1");

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    ASSERT_EQ(result.exitCode, ExitCode::kSuccess) << result.stdoutText;
    EXPECT_TRUE(result.stderrText.empty());
}

TEST_F(IdOwnerTest, WellFormedCorimEmitsKidMismatchWarningByDefault) {
    constexpr std::string_view EXPECTED_KID = "01";
    constexpr std::string_view EXPECTED_THUMBPRINT =
        "9D740249A5EDABD387E8748D9686967E2DE9AC9224865092619752DB57A3401B4FCEA748B6849439BBCDF9A812690BA5";

    const RunResult result = run_json(make_run_options(well_formed_poe_path, quote_path));

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    EXPECT_NE(result.stderrText.find("kid mismatch"), std::string::npos);
    EXPECT_NE(result.stderrText.find("protected header (" + std::string{EXPECTED_KID} + ")"), std::string::npos);
    EXPECT_NE(result.stderrText.find("signing public key (" + std::string{EXPECTED_THUMBPRINT} + ")"),
              std::string::npos);
}

TEST_F(IdOwnerTest, NoCheckKidSuppressesKidMismatchWarning) {
    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.noCheckKid     = true;
    const RunResult result = run_json(options);

    EXPECT_EQ(result.exitCode, ExitCode::kSuccess);
    EXPECT_EQ(result.stderrText.find("kid mismatch"), std::string::npos);
}

TEST_F(IdOwnerTest, MatchedKidCorimDoesNotWarnWhenCompatibleQuoteExists) {
    const RunResult result = run_json(make_run_options(matched_kid_poe_path, quote_path));

    ASSERT_EQ(result.exitCode, ExitCode::kSuccess) << result.stdoutText;
    EXPECT_EQ(result.jsonOutput.at("status"), "ok");
    EXPECT_EQ(result.stderrText.find("kid mismatch"), std::string::npos);
}

TEST_F(IdOwnerTest, CertOutFileMatchesSigningCertChainPem) {
    const std::filesystem::path cert_out_path = tmp_dir / "signing-chain.pem";

    auto options           = make_run_options(well_formed_poe_path, quote_path);
    options.certOut        = cert_out_path.string();
    const RunResult result = run_json(options);

    ASSERT_EQ(result.exitCode, ExitCode::kSuccess) << result.stdoutText;
    expect_expected_output(result, /*expected_anchor=*/false, /*expected_chain=*/true);
    EXPECT_EQ(shared::read_file<std::string>(cert_out_path), expected_data.signingCertChainPem);
}

TEST_F(IdOwnerTest, VerificationTimestampHonorsEffectiveValidityEdges) {
    const auto one_second       = std::chrono::seconds(1);
    const auto effective_before = shared::parse_rfc3339(expected_data.effectiveNotBefore);
    const auto effective_after  = shared::parse_rfc3339(expected_data.effectiveNotAfter);

    auto at_not_before_options                  = make_run_options(well_formed_poe_path, quote_path);
    at_not_before_options.verificationTimestamp = expected_data.effectiveNotBefore;
    const RunResult at_not_before               = run_json(at_not_before_options);
    EXPECT_EQ(at_not_before.exitCode, ExitCode::kSuccess);

    auto before_not_before_options                  = make_run_options(well_formed_poe_path, quote_path);
    before_not_before_options.verificationTimestamp = shared::format_rfc3339(effective_before - one_second);
    const RunResult before_not_before               = run_json(before_not_before_options);
    EXPECT_EQ(before_not_before.exitCode, to_exit_code(ToolStatus::kErrorPoeNotValidAtTimestamp));
    EXPECT_EQ(before_not_before.jsonOutput.at("errorCode").get<int>(),
              static_cast<int>(ToolStatus::kErrorPoeNotValidAtTimestamp));

    auto before_not_after_options                  = make_run_options(well_formed_poe_path, quote_path);
    before_not_after_options.verificationTimestamp = shared::format_rfc3339(effective_after - one_second);
    const RunResult before_not_after               = run_json(before_not_after_options);
    EXPECT_EQ(before_not_after.exitCode, ExitCode::kSuccess);

    auto at_not_after_options                  = make_run_options(well_formed_poe_path, quote_path);
    at_not_after_options.verificationTimestamp = expected_data.effectiveNotAfter;
    const RunResult at_not_after               = run_json(at_not_after_options);
    EXPECT_EQ(at_not_after.exitCode, to_exit_code(ToolStatus::kErrorPoeNotValidAtTimestamp));
    EXPECT_EQ(at_not_after.jsonOutput.at("errorCode").get<int>(),
              static_cast<int>(ToolStatus::kErrorPoeNotValidAtTimestamp));

    auto after_not_after_options                  = make_run_options(well_formed_poe_path, quote_path);
    after_not_after_options.verificationTimestamp = shared::format_rfc3339(effective_after + one_second);
    const RunResult after_not_after               = run_json(after_not_after_options);
    EXPECT_EQ(after_not_after.exitCode, to_exit_code(ToolStatus::kErrorPoeNotValidAtTimestamp));
    EXPECT_EQ(after_not_after.jsonOutput.at("errorCode").get<int>(),
              static_cast<int>(ToolStatus::kErrorPoeNotValidAtTimestamp));
}

TEST_F(IdOwnerTest, PiidMismatchFailureJsonReportsExactPlatformInstanceIds) {
    constexpr std::string_view EXPECTED_CORIM_PIID = "1112131415161718191A1B1C1D1E1F20";
    constexpr std::string_view EXPECTED_QUOTE_PIID = "0102030405060708090A0B0C0D0E0F10";

    const RunResult result = run_json(make_run_options(mismatch_piid_poe_path, quote_path));

    EXPECT_EQ(result.exitCode, to_exit_code(ToolStatus::kErrorPiidMismatch));
    EXPECT_EQ(result.jsonOutput.at("errorCode").get<int>(), static_cast<int>(ToolStatus::kErrorPiidMismatch));
    EXPECT_EQ(result.jsonOutput.at("status").get<std::string>(), "error");
    EXPECT_EQ(result.jsonOutput.at("error").get<std::string>(), "ERROR_PIID_MISMATCH");
    EXPECT_EQ(result.jsonOutput.at("errorClass").get<std::string>(), "policy");
    ASSERT_TRUE(result.jsonOutput.contains("corimPlatformInstanceId"));
    ASSERT_TRUE(result.jsonOutput.contains("quotePlatformInstanceId"));
    EXPECT_EQ(result.jsonOutput.at("corimPlatformInstanceId").get<std::string>(), EXPECTED_CORIM_PIID);
    EXPECT_EQ(result.jsonOutput.at("quotePlatformInstanceId").get<std::string>(), EXPECTED_QUOTE_PIID);
}

}  // namespace

}  // namespace intel::dcap::poe::eval
