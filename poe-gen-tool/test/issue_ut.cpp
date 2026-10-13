/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "pem_test_helpers.h"
#include "poe_tool_test_helpers.h"
#include "constants.h"
#include "commands/issue.h"
#include "scoped_env_var.h"
#include "temp_dir.h"
#include "file_utils.h"

#include <filesystem>
#include <string>

namespace intel::dcap::poe::gen {

namespace {

// Minimal valid platform manifest (hex-encoded) carrying a known PIID/PRID.
// Mirrors buildMinimalValidPM() in ExtractUT so issue exercises a real
// extract path end-to-end.
std::string buildMinimalValidPM(
    const std::string& piid = "AABBCCDDEEFF00112233445566778899",
    const std::string& prid = "11223344556677889900AABBCCDDEEFF") {
    std::string pm;
    pm.reserve(1092);
    pm += "178E874B49E44AA599BB3057170925B40000010000"
          "84947AC684404189902A7E76CD6589260000010000";
    pm += std::string(22, '0');
    pm += piid;
    pm += std::string(848, '0');
    pm += "01000000B40BC4671AB54066B7F960B6504BC18B";
    pm += std::string(34, '0');
    pm += prid;
    return pm;
}

}  // namespace

// --- issue -- CLI parsing tests ----------------------------------------------

TEST(IssueParseTest, Help_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "issue", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(IssueParseTest, NoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "issue",
                       "--signature-provider", "key:signer.key"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(IssueParseTest, NoKey_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "issue", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(IssueParseTest, UnknownProviderScheme_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "issue",
                       "--signature-provider", "vault:foo", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(IssueParseTest, InputAndKey_Defaults) {
    auto r = runParse({"poe-gen-tool", "issue",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,  Command::kIssue);
    EXPECT_EQ(opts.fileName, "manifest.bin");
    EXPECT_EQ(opts.keyFile,  "signer.key");
    // Type left unresolved at parse time; run_issue autodetects.
    EXPECT_EQ(opts.inputType, InputType::kNone);
    EXPECT_FALSE(opts.includeDeviceIds);
    EXPECT_FALSE(opts.generate.configFile.has_value());
    EXPECT_TRUE(opts.outFile.empty());
}

TEST(IssueParseTest, TypeAndDeviceIds_Parsed) {
    auto r = runParse({"poe-gen-tool", "issue", "--type", "pm", "--deviceids",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.inputType, InputType::kPM);
    EXPECT_TRUE(opts.includeDeviceIds);
}

TEST(IssueParseTest, DuplicateType_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "issue", "--type", "pm", "--type", "quote",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(IssueParseTest, GenerateFlags_Parsed) {
    auto r = runParse({
        "poe-gen-tool", "issue",
        "--config",      "custom.yml",
        "--signer-name", "Intel Corp",
        "--owner-name",  "My Owner",
        "--kid",         "key-001",
        "--not-before",  "2026-01-01T00:00:00Z",
        "--not-after",   "2027-01-01T00:00:00Z",
        "--refresh-uri", "https://example.com/corim/{PIID}",
        "--x5chain",     "chain.pem",
        "--strip-root",
        "--signature-provider", "key:signer.key",
        "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.fileName,             "manifest.bin");
    EXPECT_EQ(opts.keyFile,              "signer.key");
    ASSERT_TRUE(opts.generate.configFile.has_value());
    EXPECT_EQ(*opts.generate.configFile, "custom.yml");
    EXPECT_EQ(opts.generate.signerName,  "Intel Corp");
    EXPECT_EQ(opts.generate.ownerName,   "My Owner");
    EXPECT_EQ(opts.generate.kid,         "key-001");
    EXPECT_EQ(opts.generate.notBefore,   "2026-01-01T00:00:00Z");
    EXPECT_EQ(opts.generate.notAfter,    "2027-01-01T00:00:00Z");
    EXPECT_EQ(opts.generate.refreshUri,  "https://example.com/corim/{PIID}");
    EXPECT_EQ(opts.generate.x5chainFile, "chain.pem");
    EXPECT_TRUE(opts.generate.stripSelfSignedRoot);
}

TEST(IssueParseTest, ConfigEmptyValue_IsEngaged) {
    auto r = runParse({"poe-gen-tool", "issue", "--config", "",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));

    const auto& opts = std::get<ParsedOptions>(r);
    ASSERT_TRUE(opts.generate.configFile.has_value());
    EXPECT_TRUE(opts.generate.configFile->empty());
}

TEST(IssueParseTest, LifetimeDays_Parsed) {
    auto r = runParse({"poe-gen-tool", "issue",
                       "--lifetime-days", "365",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.lifetimeDays, 365);
    EXPECT_TRUE(opts.generate.lifetimeDaysSet);
}

TEST(IssueParseTest, OutFlag_Parsed) {
    auto r = runParse({"poe-gen-tool", "issue",
                       "--signature-provider", "key:signer.key",
                       "--out", "custom.corim", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).outFile, "custom.corim");
}

TEST(IssueParseTest, PubkeyAndX5chain_BothAcceptedAtParse) {
    // Parser accepts both; the mutual-exclusion check lives in run_generate.
    auto r = runParse({"poe-gen-tool", "issue", "--pubkey", "k.pem",
                       "--x5chain", "c.pem",
                       "--signature-provider", "key:signer.key", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.pubkeyFile,  "k.pem");
    EXPECT_EQ(opts.generate.x5chainFile, "c.pem");
}

// --- issue -- run_issue integration tests ------------------------------------

class IssueTest : public ::testing::Test {
protected:
    test::TempDir tmpDir;
    test::ScopedEnvVar suppress_warnings_env{
        "POE_NO_BACKWARD_COMPAT_WARNINGS", "1"};
    std::string keyPath;
    std::string certPath;

    void SetUp() override {
        // A self-signed P-384 leaf; its key signs the CoRIM and its cert is
        // embedded as x5chain[0]. Passing --x5chain lets generate derive a
        // --kid that matches the leaf, which run_sign then verifies against
        // the key.
        auto key = test_helpers::make_ec_key("P-384");
        auto cert = test_helpers::make_cert("Test Signer", key.get());
        keyPath  = (tmpDir / "signer.key").string();
        certPath = (tmpDir / "leaf.pem").string();
        test_helpers::write_privkey_pem(key.get(), keyPath);
        test_helpers::write_cert_pem(cert.get(), certPath);
    }

    std::string write(const std::string& name, const std::string& contents) const {
        const auto path = (tmpDir / name).string();
        shared::write_file(path, contents);
        return path;
    }

    // IssueParams wired to sign successfully: x5chain + matching key.
    IssueParams baseParams(const std::string& pm_path) const {
        IssueParams p;
        p.inputFile   = pm_path;
        p.type        = InputType::kPM;
        p.ownerName   = "Test Owner";
        p.x5chainFile = certPath;
        p.keyFile     = keyPath;
        p.outFile     = (tmpDir / "poe.signed.corim").string();
        return p;
    }
};

TEST_F(IssueTest, HappyPath_PM_ProducesSignedCorim) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    const auto p  = baseParams(pm);

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(p.outFile));
    EXPECT_GT(std::filesystem::file_size(p.outFile), 0U);
}

TEST_F(IssueTest, HappyPath_Verbose_EmitsProgressLogs) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    auto p  = baseParams(pm);
    p.verbose = true;

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Success);
    EXPECT_NE(err.str().find("[INFO] issue:"), std::string::npos);
    EXPECT_NE(err.str().find("done: wrote"),   std::string::npos);
}

TEST_F(IssueTest, Autodetect_PM_Succeeds) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    auto p = baseParams(pm);
    p.type = InputType::kNone;  // force autodetect inside run_issue

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(p.outFile));
}

TEST_F(IssueTest, DefaultOutputName_UsedWhenUnset) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    auto p = baseParams(pm);
    p.outFile.clear();  // -> default relative name

    const auto prev = std::filesystem::current_path();
    std::filesystem::current_path(tmpDir.path());
    std::ostringstream sink;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));
        EXPECT_EQ(run_issue(p), ExitCode::Success);
    }
    // Default is <input_basename>.signed.corim.cbor.
    const bool out_ok = std::filesystem::exists(tmpDir / "manifest.signed.corim.cbor");
    std::filesystem::current_path(prev);
    EXPECT_TRUE(out_ok);
}

TEST_F(IssueTest, NonexistentInput_ReturnsInput_NoOutput) {
    IssueParams p = baseParams((tmpDir / "missing.hex").string());

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(IssueTest, AutodetectUnknownInput_ReturnsInput) {
    // 32 bytes that match no known artefact header.
    const auto junk = write("junk.bin", std::string(32, '\x7f'));
    IssueParams p = baseParams(junk);
    p.type = InputType::kNone;

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(IssueTest, SignStageFails_KeyMismatch_ReturnsInput_NoOutput) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    IssueParams p = baseParams(pm);
    // Replace the key with an unrelated one: extract + generate succeed, but
    // sign rejects the key/x5chain[0] mismatch.
    auto other = test_helpers::make_ec_key("P-384");
    p.keyFile  = (tmpDir / "other.key").string();
    test_helpers::write_privkey_pem(other.get(), p.keyFile);

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_issue(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(IssueTest, NoIntermediateFilesLeftBehind) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    const auto p  = baseParams(pm);

    // Point the temp directory used by run_issue at a dedicated, initially
    // empty directory so cleanup can be observed deterministically, rather than
    // scanning the shared system temp dir (which is racy under parallel runs and
    // couples the test to the internal mkdtemp naming). The output files are
    // absolute paths under tmpDir, so only the private intermediate lands here.
    const auto scratch = tmpDir / "tmproot";
    std::filesystem::create_directories(scratch);
    std::ostringstream sink;
    ExitCode rc;
    {
        const test::ScopedEnvVar tmpdir("TMPDIR", scratch.string());
        StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));
        rc = run_issue(p);
    }

    ASSERT_EQ(rc, ExitCode::Success);
    // run_issue created its private working directory under TMPDIR and must
    // remove it before returning, leaving the scratch directory empty.
    EXPECT_TRUE(std::filesystem::is_empty(scratch));
}

}  // namespace intel::dcap::poe::gen
