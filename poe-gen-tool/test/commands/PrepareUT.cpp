/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../poe_tool_test_helpers.h"
#include "constants.h"
#include "prepare.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>
#include <string>

#include <unistd.h>

using namespace intel::dcap::poe::gen;

namespace {

// Restores the process working directory on scope exit so a test that must run
// from inside a temp directory cannot leak CWD state to later tests, even if an
// assertion throws.
class CurrentPathGuard {
public:
    explicit CurrentPathGuard(const std::filesystem::path& dir)
        : prev_(std::filesystem::current_path()) {
        std::filesystem::current_path(dir);
    }
    ~CurrentPathGuard() {
        std::error_code ec;
        std::filesystem::current_path(prev_, ec);
    }
    CurrentPathGuard(const CurrentPathGuard&)            = delete;
    CurrentPathGuard& operator=(const CurrentPathGuard&) = delete;

private:
    std::filesystem::path prev_;
};

// A valid 96-hex-char kid (== 48 bytes == SHA-384 size).
constexpr const char* kValidKidHex =
    "000102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f";

// Minimal valid platform manifest (hex-encoded) carrying a known PIID/PRID.
// Mirrors buildMinimalValidPM() in ExtractUT so prepare exercises a real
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

// --- prepare -- CLI parsing tests --------------------------------------------

TEST(PrepareParseTest, Help_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "prepare", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(PrepareParseTest, NoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "prepare"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(PrepareParseTest, InputFileOnly_Defaults) {
    auto r = runParse({"poe-gen-tool", "prepare", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,   Command::kPrepare);
    EXPECT_EQ(opts.fileName,  "manifest.bin");
    // Type left unresolved at parse time; run_prepare autodetects.
    EXPECT_EQ(opts.inputType, InputType::kNone);
    EXPECT_FALSE(opts.includeDeviceIds);
    EXPECT_TRUE(opts.prepare.outCtxFile.empty());
    EXPECT_TRUE(opts.prepare.outTbsFile.empty());
}

TEST(PrepareParseTest, TypeAndDeviceIds_Parsed) {
    auto r = runParse({"poe-gen-tool", "prepare", "--type", "pm",
                       "--deviceids", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.inputType, InputType::kPM);
    EXPECT_TRUE(opts.includeDeviceIds);
}

TEST(PrepareParseTest, DuplicateType_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "prepare", "--type", "pm",
                       "--type", "quote", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(PrepareParseTest, GenerateFlags_Parsed) {
    auto r = runParse({
        "poe-gen-tool", "prepare",
        "--config",      "custom.yml",
        "--signer-name", "Intel Corp",
        "--owner-name",  "My Owner",
        "--kid",         kValidKidHex,
        "--not-before",  "2026-01-01T00:00:00Z",
        "--not-after",   "2027-01-01T00:00:00Z",
        "--refresh-uri", "https://example.com/corim/{PIID}",
        "--x5chain",     "chain.pem",
        "--strip-root",
        "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.fileName,                 "manifest.bin");
    EXPECT_EQ(opts.generate.configFile,      "custom.yml");
    EXPECT_EQ(opts.generate.signerName,      "Intel Corp");
    EXPECT_EQ(opts.generate.ownerName,       "My Owner");
    EXPECT_EQ(opts.generate.kid,             kValidKidHex);
    EXPECT_EQ(opts.generate.notBefore,       "2026-01-01T00:00:00Z");
    EXPECT_EQ(opts.generate.notAfter,        "2027-01-01T00:00:00Z");
    EXPECT_EQ(opts.generate.refreshUri,      "https://example.com/corim/{PIID}");
    EXPECT_EQ(opts.generate.x5chainFile,     "chain.pem");
    EXPECT_TRUE(opts.generate.stripSelfSignedRoot);
}

TEST(PrepareParseTest, LifetimeDays_Parsed) {
    auto r = runParse({"poe-gen-tool", "prepare",
                       "--lifetime-days", "365", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.lifetimeDays, 365);
    EXPECT_TRUE(opts.generate.lifetimeDaysSet);
}

TEST(PrepareParseTest, PubkeyAndX5chain_BothAcceptedAtParse) {
    // Parser accepts both; the mutual-exclusion check lives in run_generate.
    auto r = runParse({"poe-gen-tool", "prepare",
                       "--pubkey", "k.pem", "--x5chain", "c.pem", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.generate.pubkeyFile,  "k.pem");
    EXPECT_EQ(opts.generate.x5chainFile, "c.pem");
}

TEST(PrepareParseTest, OutCtxOutTbs_Parsed) {
    auto r = runParse({"poe-gen-tool", "prepare",
                       "--out-ctx", "a.ctx", "--out-tbs", "b.tbs", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.prepare.outCtxFile, "a.ctx");
    EXPECT_EQ(opts.prepare.outTbsFile, "b.tbs");
}

// --- prepare -- run_prepare integration tests --------------------------------

class PrepareTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;

    void SetUp() override {
        const auto base = std::filesystem::temp_directory_path();
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<unsigned long long> dist;
        bool created = false;
        for (int i = 0; i < 16 && !created; ++i) {
            tmpDir = base / ("poe_prepare_ut_" + std::to_string(dist(gen)));
            created = std::filesystem::create_directories(tmpDir);
        }
        ASSERT_TRUE(created) << "Could not create temp directory";
        // Suppress the extract PRID warning so test logs stay clean.
        ::setenv("POE_NO_BACKWARD_COMPAT_WARNINGS", "1", /*overwrite=*/1);
    }
    void TearDown() override {
        ::unsetenv("POE_NO_BACKWARD_COMPAT_WARNINGS");
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    }

    std::string write(const std::string& name, const std::string& contents) const {
        const auto path = (tmpDir / name).string();
        std::ofstream f(path, std::ios::binary);
        EXPECT_TRUE(f.is_open()) << "Failed to open temp file for writing: " << path;
        f << contents;
        EXPECT_TRUE(f.good()) << "Failed to write temp file: " << path;
        return path;
    }

    std::string writeConfig() const {
        return write("poe-gen-tool.cfg",
                     std::string("config-schema-version: 1\n"
                                 "signer:\n"
                                 "  name: Test Signer\n"
                                 "  kid: \"") + kValidKidHex + "\"\n"
                                 "endorsement:\n"
                                 "  owner-name: Test Owner\n");
    }

    // Build PrepareParams with explicit output paths inside tmpDir.
    PrepareParams baseParams(const std::string& pm_path,
                             const std::string& cfg_path) const {
        PrepareParams p;
        p.inputFile  = pm_path;
        p.type       = InputType::kPM;
        p.configFile = cfg_path;
        p.outCtxFile = (tmpDir / "out.ctx.cbor").string();
        p.outTbsFile = (tmpDir / "out.tbs.cbor").string();
        return p;
    }
};

TEST_F(PrepareTest, HappyPath_PM_ProducesCtxAndTbs) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    const auto p   = baseParams(pm, cfg);

    // The generate stage prints an artefact summary (and an [INFO] signing-key
    // locator line) to std streams even in non-verbose mode, so redirect them to
    // keep the test output clean.
    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(p.outCtxFile));
    EXPECT_TRUE(std::filesystem::exists(p.outTbsFile));
    EXPECT_GT(std::filesystem::file_size(p.outCtxFile), 0U);
    EXPECT_GT(std::filesystem::file_size(p.outTbsFile), 0U);
}

TEST_F(PrepareTest, HappyPath_Verbose_EmitsProgressLogs) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    auto p   = baseParams(pm, cfg);
    p.verbose = true;

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Success);
    EXPECT_NE(err.str().find("[INFO] prepare:"), std::string::npos);
}

TEST_F(PrepareTest, Autodetect_PM_Succeeds) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    auto p   = baseParams(pm, cfg);
    p.type   = InputType::kNone;  // force autodetect inside run_prepare

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(p.outCtxFile));
    EXPECT_TRUE(std::filesystem::exists(p.outTbsFile));
}

TEST_F(PrepareTest, DefaultOutputNames_UsedWhenUnset) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    PrepareParams p;
    p.inputFile  = pm;
    p.type       = InputType::kPM;
    p.configFile = cfg;
    // outCtxFile/outTbsFile left empty -> defaults relative to CWD.

    // Run from inside tmpDir so the default relative names land there. The RAII
    // guard restores the previous CWD even if an assertion below throws.
    const CurrentPathGuard cwd_guard(tmpDir);
    std::ostringstream sink;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));
        EXPECT_EQ(run_prepare(p), ExitCode::Success);
    }
    EXPECT_TRUE(std::filesystem::exists(
        tmpDir / std::string(constants::kDefaultOutputFileName)));
    EXPECT_TRUE(std::filesystem::exists(
        tmpDir / std::string(constants::kDefaultTbsFileName)));
}

TEST_F(PrepareTest, NonexistentInput_ReturnsInput_NoOutputs) {
    const auto cfg = writeConfig();
    PrepareParams p = baseParams((tmpDir / "missing.hex").string(), cfg);

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outCtxFile));
    EXPECT_FALSE(std::filesystem::exists(p.outTbsFile));
}

TEST_F(PrepareTest, SameCtxAndTbsPath_ReturnsInput_NoOverwrite) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    PrepareParams p = baseParams(pm, cfg);
    // --out-ctx == --out-tbs would let derive-tbs clobber the ctx envelope.
    const auto shared = (tmpDir / "collision.cbor").string();
    p.outCtxFile = shared;
    p.outTbsFile = shared;

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(shared));
}

TEST_F(PrepareTest, AutodetectUnknownInput_ReturnsInput) {
    // 32 bytes that match no known artefact header.
    const auto junk = write("junk.bin", std::string(32, '\x7f'));
    const auto cfg  = writeConfig();
    PrepareParams p = baseParams(junk, cfg);
    p.type = InputType::kNone;

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outCtxFile));
    EXPECT_FALSE(std::filesystem::exists(p.outTbsFile));
}

TEST_F(PrepareTest, GenerateStageFails_MissingSigner_ReturnsInput_NoTbs) {
    const auto pm = write("manifest.hex", buildMinimalValidPM());
    // Config without a signer name -> generate fails after a successful extract.
    const auto cfg = write("no_signer.cfg",
                           std::string("config-schema-version: 1\n"
                                       "endorsement:\n  owner-name: Owner\n"
                                       "signer:\n  kid: \"") + kValidKidHex + "\"\n");
    PrepareParams p = baseParams(pm, cfg);

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    EXPECT_EQ(run_prepare(p), ExitCode::Input);
    // The TBS stage never ran, so no TBS file was produced.
    EXPECT_FALSE(std::filesystem::exists(p.outTbsFile));
}

TEST_F(PrepareTest, NoIntermediateJsonLeftBehind) {
    const auto pm  = write("manifest.hex", buildMinimalValidPM());
    const auto cfg = writeConfig();
    const auto p   = baseParams(pm, cfg);

    // Point the temp directory used by run_prepare at a dedicated, initially
    // empty directory so cleanup can be observed deterministically, rather than
    // scanning the shared system temp dir (which is racy under parallel runs and
    // couples the test to the internal mkdtemp naming). The ctx/tbs outputs are
    // absolute paths under tmpDir, so only the private intermediate lands here.
    const auto scratch = tmpDir / "tmproot";
    std::filesystem::create_directories(scratch);
    const char* const prev_tmpdir = ::getenv("TMPDIR");
    const std::string saved_tmpdir = prev_tmpdir ? prev_tmpdir : "";
    ::setenv("TMPDIR", scratch.c_str(), /*overwrite=*/1);

    std::ostringstream sink;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));
        rc = run_prepare(p);
    }

    // Restore TMPDIR before asserting so a failure cannot leak env state.
    if (prev_tmpdir) {
        ::setenv("TMPDIR", saved_tmpdir.c_str(), /*overwrite=*/1);
    } else {
        ::unsetenv("TMPDIR");
    }

    ASSERT_EQ(rc, ExitCode::Success);
    // run_prepare created its private working directory under TMPDIR and must
    // remove it before returning, leaving the scratch directory empty.
    EXPECT_TRUE(std::filesystem::is_empty(scratch));
}

TEST(PrepareParseTest, DuplicateSignerName_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "prepare",
                       "--signer-name", "A", "--signer-name", "B", "manifest.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
