/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../poe_tool_test_helpers.h"

#include <filesystem>
#include <fstream>
#include <random>

using namespace intel::tools::poe;

// ── extract command — CLI parsing tests ───────────────────────────────────────

TEST(ExtractParseTest, ExtractHelp_ReturnsZero)
{
    auto r = runParse({"poe-gen-tool", "extract", "--help"});
    ASSERT_TRUE(std::holds_alternative<int>(r));
    EXPECT_EQ(std::get<int>(r), 0);
}

TEST(ExtractParseTest, ExtractNoType_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "extract", "file.hex"});
    ASSERT_TRUE(std::holds_alternative<int>(r));
    EXPECT_EQ(std::get<int>(r), 2);
}

TEST(ExtractParseTest, ExtractTypeWithoutFile_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm"});
    ASSERT_TRUE(std::holds_alternative<int>(r));
    EXPECT_EQ(std::get<int>(r), 2);
}

TEST(ExtractParseTest, ExtractUnknownType_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "invalid", "file"});
    ASSERT_TRUE(std::holds_alternative<int>(r));
    EXPECT_EQ(std::get<int>(r), 2);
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

TEST(ExtractParseTest, ExtractDefaults_OutFileEmptyNoDeviceIdsFalse)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_TRUE(opts.outFile.empty());
    EXPECT_FALSE(opts.noDeviceIds);
}

TEST(ExtractParseTest, ExtractOutOption_SetsOutFile)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "--out", "result.json", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.outFile, "result.json");
    EXPECT_FALSE(opts.noDeviceIds);
}

TEST(ExtractParseTest, ExtractShortOutOption_SetsOutFile)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "-o", "out.json", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).outFile, "out.json");
}

TEST(ExtractParseTest, ExtractNoDeviceIds_SetsFlag)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm", "--no-deviceids", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_TRUE(opts.noDeviceIds);
    EXPECT_TRUE(opts.outFile.empty());
}

TEST(ExtractParseTest, ExtractNoDeviceIds_NonPmType_FlagStillParsed)
{
    // --no-deviceids is accepted by the parser for any type; the warning is
    // emitted at run time in run_extract(), not at parse time.
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pck_cert",
                       "--no-deviceids", "cert.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_TRUE(std::get<ParsedOptions>(r).noDeviceIds);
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

    const int rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                               outFile.string(), /*noDeviceIds=*/false);
    EXPECT_EQ(rc, 0);
    ASSERT_TRUE(std::filesystem::exists(outFile));

    std::ifstream ifs(outFile);
    std::string content((std::istreambuf_iterator<char>(ifs)),
                         std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("platformInstanceId"), std::string::npos);
    EXPECT_NE(content.find("deviceIds"),          std::string::npos);
}

TEST_F(RunExtractTest, PM_OutPathIsDirectory_ReturnsOne)
{
    const auto inFile = path("manifest.hex");
    writeFile(inFile, buildMinimalValidPM());

    // tmpDir itself is an existing directory — must be rejected.
    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const int rc = run_extract(InputType::kPM, inFile.string(), /*verbose=*/false,
                               tmpDir.string(), /*noDeviceIds=*/false);
    EXPECT_EQ(rc, 1);
}

TEST_F(RunExtractTest, PM_NonExistentInputFile_ReturnsOne)
{
    const auto outFile = path("out.json");

    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));

    const int rc = run_extract(InputType::kPM, path("no_such.hex").string(), /*verbose=*/false,
                               outFile.string(), /*noDeviceIds=*/false);
    EXPECT_EQ(rc, 1);
    EXPECT_FALSE(std::filesystem::exists(outFile));
}

TEST(ExtractParseTest, ExtractOutAndNoDeviceIds_BothSet)
{
    auto r = runParse({"poe-gen-tool", "extract", "--type", "pm",
                       "--out", "out.json", "--no-deviceids", "f.hex"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.outFile, "out.json");
    EXPECT_TRUE(opts.noDeviceIds);
}
