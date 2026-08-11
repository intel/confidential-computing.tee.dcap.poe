/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/print.h"
#include "exit_code.h"
#include "logging.h"
#include "poe_corim_parser.h"
#include "temp_dir.h"
#include "file_utils.h"

#include "test_data_loader.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

namespace {

// Trims leading/trailing whitespace from `s`.
[[nodiscard]] std::string trim(const std::string& s) {
    const auto first = s.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) {
        return {};
    }
    const auto last = s.find_last_not_of(" \t\r\n");
    return s.substr(first, last - first + 1);
}

// Matches a full line equal to `expected`, ignoring leading/trailing whitespace.
[[nodiscard]] bool has_line(const std::string& text, const std::string& expected) {
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        if (trim(line) == expected) {
            return true;
        }
    }
    return false;
}

// Matches a "key: value" line (any amount of whitespace around the colon and around value),
// ignoring formatting/column alignment.
[[nodiscard]] bool has_key_value(const std::string& text, const std::string& key, const std::string& value) {
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        const std::string trimmed = trim(line);
        const auto colon          = trimmed.find(':');
        if (colon != std::string::npos && trim(trimmed.substr(0, colon)) == key &&
            trim(trimmed.substr(colon + 1)) == value) {
            return true;
        }
    }
    return false;
}

class PrintTest : public ::testing::Test {
protected:
    test::TempDir tmp_dir;

    void SetUp() override {
        // poe_error()/log_message() are gated by a global verbosity level (default kNone in
        // unit-test binaries), so raise it here to make error diagnostics observable on stderr.
        shared::set_verbosity_level(shared::LogLevel::kError);
    }

    void TearDown() override { shared::set_verbosity_level(shared::LogLevel::kNone); }

    [[nodiscard]] std::string write_file(const std::string& name, const std::vector<std::byte>& bytes) const {
        const auto file_path = tmp_dir / name;
        shared::write_file(file_path, bytes);
        return file_path.string();
    }
};

}  // namespace

TEST_F(PrintTest, AutodetectQuoteSucceeds) {
    const std::filesystem::path file_path = test::copy_test_data("quote.sgx_v3.dat", tmp_dir / "quote.bin");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::nullopt, /*json=*/false);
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
    const std::filesystem::path file_path =
        test::copy_test_data("corim.well_formed.signed.cbor", tmp_dir / "corim.cbor");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::nullopt, /*json=*/false);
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
    const std::filesystem::path file_path = test::copy_test_data("quote.sgx_v3.dat", tmp_dir / "quote.bin");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::optional<std::string>("quote"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "teeType", "SGX"));
    EXPECT_TRUE(has_key_value(out, "quoteVersion", "3"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, MatchingTypePoeSucceeds) {
    const std::filesystem::path file_path =
        test::copy_test_data("corim.well_formed.signed.cbor", tmp_dir / "corim.cbor");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::optional<std::string>("poe"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kSuccess);
    EXPECT_TRUE(has_key_value(out, "kid", "01"));
    EXPECT_TRUE(has_key_value(out, "leaf-CN", "POE Test Leaf"));
    EXPECT_TRUE(has_key_value(out, "platformInstanceId", "0102030405060708090A0B0C0D0E0F10"));
    EXPECT_TRUE(err.empty());
}

TEST_F(PrintTest, TypePoeOnQuoteBytesFailsWithMismatch) {
    const std::filesystem::path file_path = test::copy_test_data("quote.sgx_v3.dat", tmp_dir / "quote.bin");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::optional<std::string>("poe"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("mismatch"), std::string::npos);
    EXPECT_NE(err.find("poe"), std::string::npos);
    EXPECT_NE(err.find("quote"), std::string::npos);
}

TEST_F(PrintTest, TypeQuoteOnCorimBytesFailsWithMismatch) {
    const std::filesystem::path file_path =
        test::copy_test_data("corim.well_formed.signed.cbor", tmp_dir / "corim.cbor");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::optional<std::string>("quote"), /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("mismatch"), std::string::npos);
    EXPECT_NE(err.find("poe"), std::string::npos);
    EXPECT_NE(err.find("quote"), std::string::npos);
}

TEST_F(PrintTest, InvalidTypeValueFails) {
    const std::filesystem::path file_path = test::copy_test_data("quote.sgx_v3.dat", tmp_dir / "quote.bin");

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::optional<std::string>("bogus"), /*json=*/false);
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

TEST_F(PrintTest, EmptyFileFailsAsInput) {
    const auto file_path = tmp_dir / "empty.bin";
    shared::write_file(file_path, std::span<const std::byte>{});

    testing::internal::CaptureStdout();
    testing::internal::CaptureStderr();
    const ExitCode code   = run_print(file_path.string(), std::nullopt, /*json=*/false);
    const std::string out = testing::internal::GetCapturedStdout();
    const std::string err = testing::internal::GetCapturedStderr();

    EXPECT_EQ(code, ExitCode::kInputFailure);
    EXPECT_TRUE(out.empty());
    EXPECT_NE(err.find("file is empty"), std::string::npos);
    EXPECT_NE(err.find(file_path.string()), std::string::npos);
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
