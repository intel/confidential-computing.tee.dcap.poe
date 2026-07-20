/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/print.h"
#include "exit_code.h"
#include "logging.h"
#include "poe_corim_parser.h"

#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <unistd.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <optional>
#include <regex>
#include <span>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

namespace {

// Escapes regex metacharacters in `literal` so it can be embedded verbatim in a pattern.
[[nodiscard]] std::string regex_escape(const std::string& literal) {
    static const std::regex special{R"([.^$|()\[\]{}*+?\\])"};
    return std::regex_replace(literal, special, R"(\$&)");
}

// Matches a "key: value" line (any amount of whitespace around the colon and around value),
// ignoring formatting/column alignment.
[[nodiscard]] bool has_key_value(const std::string& text, const std::string& key, const std::string& value) {
    const std::regex pattern(R"(^\s*)" + regex_escape(key) + R"(:\s*)" + regex_escape(value) + R"(\s*$)",
                             std::regex::multiline);
    return std::regex_search(text, pattern);
}

// Matches a full line equal to `expected`, ignoring leading/trailing whitespace.
[[nodiscard]] bool has_line(const std::string& text, const std::string& expected) {
    const std::regex pattern(R"(^\s*)" + regex_escape(expected) + R"(\s*$)", std::regex::multiline);
    return std::regex_search(text, pattern);
}

class PrintTest : public ::testing::Test {
protected:
    std::filesystem::path tmp_dir;

    void SetUp() override {
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        tmp_dir          = std::filesystem::temp_directory_path() /
                  ("poe_print_ut_" + std::to_string(::getpid()) + "_" + (info ? info->name() : "test"));
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        // poe_error()/log_message() are gated by a global verbosity level (default kNone in
        // unit-test binaries), so raise it here to make error diagnostics observable on stderr.
        shared::set_verbosity_level(shared::LogLevel::kError);
    }

    void TearDown() override {
        std::filesystem::remove_all(tmp_dir);
        shared::set_verbosity_level(shared::LogLevel::kNone);
    }

    [[nodiscard]] std::string write_file(const std::string& name, const std::vector<std::byte>& bytes) const {
        const std::string file_path = (tmp_dir / name).string();
        std::ofstream out(file_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        return file_path;
    }
};

}  // namespace

TEST_F(PrintTest, AutodetectQuoteSucceeds) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");
    const std::string file_path               = write_file("quote.bin", sgx_v3_quote);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::nullopt, /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "teeType", "SGX"));
    EXPECT_TRUE(has_key_value(out, "quoteVersion", "3"));
    EXPECT_TRUE(has_key_value(out, "pckLeafSubject", "POE Test PCK"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, AutodetectCorimSucceeds) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");
    const std::string file_path                           = write_file("corim.cbor", well_formed_corim_signed);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::nullopt, /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "kid", "01"));
    EXPECT_TRUE(has_line(out, "- CN = POE Test Leaf"));
    EXPECT_TRUE(has_key_value(out, "signer-name", "Intel POE Test Signer"));
    EXPECT_TRUE(has_key_value(out, "leaf-CN", "POE Test Leaf"));
    EXPECT_TRUE(has_key_value(out, "ownerName", "Intel POE Test Owner"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, MatchingTypeQuoteSucceeds) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");
    const std::string file_path               = write_file("quote.bin", sgx_v3_quote);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::optional<std::string>("quote"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "teeType", "SGX"));
    EXPECT_TRUE(has_key_value(out, "quoteVersion", "3"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, MatchingTypePoeSucceeds) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");
    const std::string file_path                           = write_file("corim.cbor", well_formed_corim_signed);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::optional<std::string>("poe"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "kid", "01"));
    EXPECT_TRUE(has_key_value(out, "leaf-CN", "POE Test Leaf"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, TypePoeOnQuoteBytesFailsWithMismatch) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");
    const std::string file_path               = write_file("quote.bin", sgx_v3_quote);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::optional<std::string>("poe"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("mismatch"), std::string::npos);
    EXPECT_NE(err.find("poe"), std::string::npos);
    EXPECT_NE(err.find("quote"), std::string::npos);
}

TEST_F(PrintTest, TypeQuoteOnCorimBytesFailsWithMismatch) {
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");
    const std::string file_path                           = write_file("corim.cbor", well_formed_corim_signed);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::optional<std::string>("quote"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("mismatch"), std::string::npos);
    EXPECT_NE(err.find("poe"), std::string::npos);
    EXPECT_NE(err.find("quote"), std::string::npos);
}

TEST_F(PrintTest, InvalidTypeValueFails) {
    const std::vector<std::byte> sgx_v3_quote = test::load_test_data("quote.sgx_v3.dat");
    const std::string file_path               = write_file("quote.bin", sgx_v3_quote);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::optional<std::string>("bogus"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("Invalid --type value"), std::string::npos);
}

TEST_F(PrintTest, UnreadableFileFails) {
    const std::string file_path = (tmp_dir / "no_such_file.bin").string();

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::nullopt, /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_FALSE(err.empty());
}

TEST_F(PrintTest, CorimWithMalformedLeafCertFails) {
    // Parse the well-formed vector once to locate the exact leaf certificate DER
    // bytes within the file, then corrupt that byte range in a copy of the file so
    // it can no longer parse as X.509. `print` must fail loudly instead of emitting
    // a "successful" summary with leafCN: "N/A".
    const std::vector<std::byte> well_formed_corim_signed = test::load_test_data("corim.well_formed.signed.cbor");

    eval_lib::CorimParser parser;
    eval_lib::CorimData cd;
    ASSERT_EQ(
        parser.parse(std::span<const std::byte>(well_formed_corim_signed.data(), well_formed_corim_signed.size()), cd),
        PoeStatus::OK);
    ASSERT_FALSE(cd.x5chain.empty());
    const std::vector<std::byte>& leaf_der = cd.x5chain[0];

    std::vector<std::byte> corim_bytes = well_formed_corim_signed;
    const auto match = std::search(corim_bytes.begin(), corim_bytes.end(), leaf_der.begin(), leaf_der.end());
    ASSERT_NE(match, corim_bytes.end());

    // Break the leading SEQUENCE tag byte so d2i_X509 rejects the certificate.
    *match = std::byte{0xFF};

    const std::string file_path = write_file("corim_bad_leaf.cbor", corim_bytes);

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path, std::nullopt, /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("Failed to parse CoRIM"), std::string::npos);
}

}  // namespace intel::dcap::poe::eval
