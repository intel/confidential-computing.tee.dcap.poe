/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../poe_tool_test_helpers.h"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <random>

using namespace intel::dcap::poe::gen;

// ── extract command — CLI parsing tests ───────────────────────────────────────

TEST(ExtractParseTest, ExtractHelp_ReturnsZero)
{
    auto r = runParse({"poe-gen-tool", "extract", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(ExtractParseTest, ExtractNoType_NonExistentFile_ReturnsInputError)
{
    // Without --type, the parser falls back to autodetect; an unreadable file
    // cannot be probed so the parser MUST fail with the input-class exit code.
    auto r = runParse({"poe-gen-tool", "extract", "file.hex"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ExtractParseTest, ExtractTypeWithoutFile_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ExtractParseTest, ExtractUnknownType_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "invalid", "file"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ExtractParseTest, ExtractTypePm_ReturnsParsedOptions)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "manifest.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,   Command::kExtract);
    EXPECT_EQ(opts.inputType, InputType::kPM);
    EXPECT_EQ(opts.fileName,  "manifest.hex");
    EXPECT_FALSE(opts.verbFlag);
}

TEST(ExtractParseTest, ExtractShortTypePm_ReturnsParsedOptions)
{
    auto r = runParse({"poe-gen-tool", "extract", "-t", "pm", "manifest.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.inputType, InputType::kPM);
    EXPECT_EQ(opts.fileName,  "manifest.hex");
}

TEST(ExtractParseTest, ExtractTypePckCert_ReturnsParsedOptions)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pck_cert", "cert.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,   Command::kExtract);
    EXPECT_EQ(opts.inputType, InputType::kPckCert);
    EXPECT_EQ(opts.fileName,  "cert.pem");
}

TEST(ExtractParseTest, ExtractTypeQuote_ReturnsParsedOptions)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "quote", "quote.dat"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,   Command::kExtract);
    EXPECT_EQ(opts.inputType, InputType::kQuote);
    EXPECT_EQ(opts.fileName,  "quote.dat");
}

TEST(ExtractParseTest, ExtractWithVerboseFlag_PropagatesVerbose)
{
    auto r = runParse({"poe-gen-tool", "--verbose", "extract", "--type", "pm", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_TRUE(std::get<ParsedOptions>(r).verbFlag);
}

TEST(ExtractParseTest, ExtractDefaults_OutFileEmptyIncludeDeviceIdsFalse)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_TRUE(opts.outFile.empty());
    EXPECT_FALSE(opts.includeDeviceIds);
}

TEST(ExtractParseTest, ExtractOutOption_SetsOutFile)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "--out", "result.json", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.outFile, "result.json");
    EXPECT_FALSE(opts.includeDeviceIds);
}

TEST(ExtractParseTest, ExtractShortOutOption_SetsOutFile)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "-o", "out.json", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).outFile, "out.json");
}

TEST(ExtractParseTest, ExtractDeviceIds_SetsFlag)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "--deviceids", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_TRUE(opts.includeDeviceIds);
    EXPECT_TRUE(opts.outFile.empty());
}

TEST(ExtractParseTest, ExtractShortDeviceIds_SetsFlag)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "-d", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_TRUE(std::get<ParsedOptions>(r).includeDeviceIds);
}

TEST(ExtractParseTest, ExtractDeviceIds_PckCertType_Rejected)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pck_cert",
                       "--deviceids", "cert.pem"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ExtractParseTest, ExtractDeviceIds_QuoteType_Rejected)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "quote",
                       "--deviceids", "quote.dat"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ExtractParseTest, ExtractDeviceIds_AutodetectedPckCert_Rejected)
{
    std::random_device rd;
    const auto file = std::filesystem::temp_directory_path() /
                      ("poe_autodetect_deviceids_" + std::to_string(rd()) + ".pem");
    {
        std::ofstream f(file, std::ios::binary);
        ASSERT_TRUE(f.is_open());
        f << "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    }

    const std::string file_arg = file.string();
    auto r = runParse({"poe-gen-tool", "extract", "--deviceids", file_arg.c_str()});
    std::filesystem::remove(file);

    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

// ── run_extract integration tests ─────────────────────────────────────────────

namespace {

// Minimal valid platform manifest (hex-encoded) with known PIID and PRID.
std::string buildMinimalValidPM(
    const std::string& piid = "AABBCCDDEEFF00112233445566778899",
    const std::string& prid = "11223344556677889900AABBCCDDEEFF")
{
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

constexpr const char* kSuppressWarningsEnv = "POE_NO_BACKWARD_COMPAT_WARNINGS";

// RAII helper: sets an env var on construction, unsets it on destruction.
struct ScopedEnvVar
{
    const char* name;
    ScopedEnvVar(const char* n, const char* value) : name(n) { ::setenv(n, value, /*overwrite=*/1); }
    ~ScopedEnvVar() { ::unsetenv(name); }
    ScopedEnvVar(const ScopedEnvVar&)            = delete;
    ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;
};

}  // namespace

class RunExtractTest : public ::testing::Test
{
protected:
    std::filesystem::path tmpDir;

    void SetUp() override
    {
        const auto base = std::filesystem::temp_directory_path();
        std::random_device rd;
        std::mt19937_64 gen(rd());
        std::uniform_int_distribution<unsigned long long> dist;
        bool created = false;
        for (int i = 0; i < 16 && !created; ++i) {
            tmpDir = base / ("poe_extract_ut_" + std::to_string(dist(gen)));
            created = std::filesystem::create_directories(tmpDir);
        }
        ASSERT_TRUE(created) << "Could not create temp directory";

        // Ensure tests start from a clean baseline w.r.t. the warning-suppression env var.
        ::unsetenv(kSuppressWarningsEnv);
    }

    void TearDown() override
    {
        std::filesystem::remove_all(tmpDir);
    }

    std::filesystem::path path(const std::string& name) const { return tmpDir / name; }

    void writeFile(const std::filesystem::path& p, const std::string& data) const
    {
        std::ofstream f(p, std::ios::binary);
        ASSERT_TRUE(f.is_open()) << "Cannot write temp file: " << p;
        f.write(data.data(), static_cast<std::streamsize>(data.size()));
    }
};

TEST_F(RunExtractTest, PM_WritesToOutFile_ReturnsZeroAndFileContainsJSON)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    // Suppress informational output during the run.
    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    outFile.string(), /*includeDeviceIds=*/true);
    EXPECT_EQ(rc, ExitCode::Success);
    ASSERT_TRUE(std::filesystem::exists(outFile));

    std::ifstream ifs(outFile);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("platformInstanceId"), std::string::npos);
    EXPECT_NE(content.find("deviceIds"),          std::string::npos);
}

TEST_F(RunExtractTest, PM_Verbose_EmitsParametersAndOkLines)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/true,
                                    outFile.string(), /*includeDeviceIds=*/true);
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_TRUE(out.str().empty());
    EXPECT_NE(err.str().find("[INFO] Parameters:"), std::string::npos);
    EXPECT_NE(err.str().find("[OK] Retrieved PIID and PRIDs"), std::string::npos);
}

TEST_F(RunExtractTest, PM_EmptyOutFile_WritesJsonToStdout)
{
    const auto inFile = path("manifest.hex");
    writeFile(inFile, buildMinimalValidPM());

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    /*outFile=*/"", /*includeDeviceIds=*/true);
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(out.str().find("platformInstanceId"), std::string::npos);
}

TEST_F(RunExtractTest, PM_OutPathIsDirectory_ReturnsOne)
{
    const auto inFile = path("manifest.hex");
    writeFile(inFile, buildMinimalValidPM());

    // tmpDir itself is an existing directory — must be rejected.
    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    tmpDir.string(), /*includeDeviceIds=*/false);
    EXPECT_EQ(rc, ExitCode::Operational);
}

TEST_F(RunExtractTest, PM_NonExistentInputFile_ReturnsOne)
{
    const auto outFile = path("out.json");

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, path("no_such.hex").string(), /*verbose=*/false,
                                    outFile.string(), /*includeDeviceIds=*/false);
    EXPECT_EQ(rc, ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(outFile));
}

// ── deviceIds opt-in semantics ────────────────────────────────────────────────

TEST_F(RunExtractTest, PM_DefaultOmitsDeviceIds_AndEmitsDeprecationWarning)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    outFile.string(), /*includeDeviceIds=*/false);
    EXPECT_EQ(rc, ExitCode::Success);

    std::ifstream ifs(outFile);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("platformInstanceId"), std::string::npos);
    EXPECT_EQ(content.find("deviceIds"),          std::string::npos);

    const std::string err = cerrSink.str();
    EXPECT_NE(err.find("PRIDs omitted"),                   std::string::npos);
    EXPECT_NE(err.find("--deviceids"),                     std::string::npos);
    EXPECT_NE(err.find(kSuppressWarningsEnv),              std::string::npos);
}

TEST_F(RunExtractTest, PM_WithIncludeDeviceIds_DoesNotEmitDeprecationWarning)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    outFile.string(), /*includeDeviceIds=*/true);
    EXPECT_EQ(rc, ExitCode::Success);

    std::ifstream ifs(outFile);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("deviceIds"), std::string::npos);

    EXPECT_EQ(cerrSink.str().find("PRIDs omitted"), std::string::npos);
}

TEST_F(RunExtractTest, PM_EnvVarSuppressesDeprecationWarning)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    ScopedEnvVar suppress(kSuppressWarningsEnv, "1");

    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                                    outFile.string(), /*includeDeviceIds=*/false);
    EXPECT_EQ(rc, ExitCode::Success);

    std::ifstream ifs(outFile);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
    EXPECT_EQ(content.find("deviceIds"), std::string::npos);

    EXPECT_EQ(cerrSink.str().find("PRIDs omitted"), std::string::npos);
}

TEST_F(RunExtractTest, PM_EnvVarOtherValue_DoesNotSuppress)
{
    const auto inFile  = path("manifest.hex");
    const auto outFile = path("result.json");
    writeFile(inFile, buildMinimalValidPM());

    ScopedEnvVar nonSuppress(kSuppressWarningsEnv, "0");

    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    (void)run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                      outFile.string(), /*includeDeviceIds=*/false);

    EXPECT_NE(cerrSink.str().find("PRIDs omitted"), std::string::npos);
}

TEST_F(RunExtractTest, PckCert_FlagOnNonPmType_NoDeprecationWarning)
{
    // The deprecation notice is specific to the PM source path.
    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    (void)run_extract(InputType::kPckCert, path("missing.pem").string(), /*verbose=*/false,
                      /*outFile=*/"", /*includeDeviceIds=*/true);

    EXPECT_EQ(cerrSink.str().find("PRIDs omitted"), std::string::npos);
}

TEST(ExtractParseTest, ExtractOutAndDeviceIds_BothSet)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm",
                       "--out", "out.json", "--deviceids", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.outFile, "out.json");
    EXPECT_TRUE(opts.includeDeviceIds);
}

// ── stream discipline + quote-version validation ──────────────────────────────

TEST_F(RunExtractTest, PM_VerboseStdoutMode_StdoutIsPureJson)
{
    const auto inFile = path("manifest.hex");
    writeFile(inFile, buildMinimalValidPM());

    std::ostringstream coutSink;
    std::ostringstream cerrSink;
    StreamRestoreGuard guard(std::cout.rdbuf(coutSink.rdbuf()), std::cerr.rdbuf(cerrSink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/true,
                                    /*outFile=*/"", /*includeDeviceIds=*/true);
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_EQ(coutSink.str().find("[INFO]"), std::string::npos);
    EXPECT_EQ(coutSink.str().find("[OK]"),   std::string::npos);
    EXPECT_NE(coutSink.str().find("platformInstanceId"), std::string::npos);
    EXPECT_NE(cerrSink.str().find("[INFO] Parameters:"), std::string::npos);
}

TEST_F(RunExtractTest, Quote_UnsupportedVersion_ReturnsInput)
{
    const auto inFile = path("quote_v1.bin");
    std::string quote(64, '\0');
    quote[0] = '\x01';  // Quote header version = 1 (unsupported)
    writeFile(inFile, quote);

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const ExitCode rc = run_extract(InputType::kQuote, inFile.string(), /*verbose=*/false,
                                    path("out.json").string(), /*includeDeviceIds=*/false);
    EXPECT_EQ(rc, ExitCode::Input);
}

// ── detect_input_type unit tests ──────────────────────────────────────────────

class DetectInputTypeTest : public RunExtractTest {};
TEST_F(DetectInputTypeTest, PmHex_ReturnsPM)
{
    const auto in = path("manifest.hex");
    writeFile(in, buildMinimalValidPM());
    EXPECT_EQ(detect_input_type(in.string()), InputType::kPM);
}

TEST_F(DetectInputTypeTest, PmHex_LowercaseGuid_ReturnsPM)
{
    const auto in = path("manifest_lower.hex");
    auto pm = buildMinimalValidPM();
    std::transform(pm.begin(), pm.begin() + 32, pm.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    writeFile(in, pm);
    EXPECT_EQ(detect_input_type(in.string()), InputType::kPM);
}

TEST_F(DetectInputTypeTest, PemCert_ReturnsPckCert)
{
    const auto in = path("cert.pem");
    writeFile(in, "-----BEGIN CERTIFICATE-----\nMIIBkTCC...\n-----END CERTIFICATE-----\n");
    EXPECT_EQ(detect_input_type(in.string()), InputType::kPckCert);
}

TEST_F(DetectInputTypeTest, PemPublicKey_ReturnsNullopt)
{
    const auto in = path("pub.pem");
    writeFile(in, "-----BEGIN PUBLIC KEY-----\nMFkwEw...\n-----END PUBLIC KEY-----\n");
    EXPECT_FALSE(detect_input_type(in.string()).has_value());
}

TEST_F(DetectInputTypeTest, PemRsaPrivateKey_ReturnsNullopt)
{
    const auto in = path("rsa.pem");
    writeFile(in, "-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----\n");
    EXPECT_FALSE(detect_input_type(in.string()).has_value());
}

TEST_F(DetectInputTypeTest, QuoteV3_ReturnsQuote)
{
    const auto in = path("quote_v3.bin");
    writeFile(in, std::string{'\x03', '\x00', '\x00', '\x00', '\x10', '\x20'});
    EXPECT_EQ(detect_input_type(in.string()), InputType::kQuote);
}

TEST_F(DetectInputTypeTest, QuoteV4_ReturnsQuote)
{
    const auto in = path("quote_v4.bin");
    writeFile(in, std::string{'\x04', '\x00', '\x00', '\x00'});
    EXPECT_EQ(detect_input_type(in.string()), InputType::kQuote);
}

TEST_F(DetectInputTypeTest, QuoteV5_ReturnsQuote)
{
    const auto in = path("quote_v5.bin");
    writeFile(in, std::string{'\x05', '\x00', '\x00', '\x00'});
    EXPECT_EQ(detect_input_type(in.string()), InputType::kQuote);
}

TEST_F(DetectInputTypeTest, UnknownBinary_ReturnsNullopt)
{
    const auto in = path("garbage.bin");
    writeFile(in, std::string{'\xFF', '\xFF', '\x42', '\x42'});
    EXPECT_FALSE(detect_input_type(in.string()).has_value());
}

TEST_F(DetectInputTypeTest, EmptyFile_ReturnsNullopt)
{
    const auto in = path("empty.bin");
    writeFile(in, "");
    EXPECT_FALSE(detect_input_type(in.string()).has_value());
}

TEST_F(DetectInputTypeTest, MissingFile_ReturnsNullopt)
{
    EXPECT_FALSE(detect_input_type(path("does_not_exist").string()).has_value());
}

TEST_F(DetectInputTypeTest, HexButWrongGuid_ReturnsNullopt)
{
    // 32 valid hex chars but not the platform-manifest GUID; first two bytes
    // 0xDE 0xAD do not match a Quote version either.
    const auto in = path("hex_other.hex");
    writeFile(in, std::string("DEADBEEFDEADBEEFDEADBEEFDEADBEEF") + "AABBCC");
    EXPECT_FALSE(detect_input_type(in.string()).has_value());
}

// ── --type-autodetect integration through the parser ─────────────────────────

TEST_F(DetectInputTypeTest, Parser_NoType_AutodetectsPmFromFile)
{
    const auto in = path("detect_pm.hex");
    writeFile(in, buildMinimalValidPM());
    const std::string inStr = in.string();
    auto r = runParse({"poe-gen-tool", "extract", inStr.c_str()});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).inputType, InputType::kPM);
}

TEST_F(DetectInputTypeTest, Parser_TypeOverridesAutodetect)
{
    // File content sniffs as Quote (v3) but --type pm must take precedence.
    const auto in = path("quote_overridden.bin");
    writeFile(in, std::string{'\x03', '\x00', '\x00', '\x00'});
    const std::string inStr = in.string();
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", inStr.c_str()});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).inputType, InputType::kPM);
}

TEST(ExtractParseTest, DuplicateType_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "extract",
                       "--type", "pm", "--type", "quote", "file.hex"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
