/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utility.h"
#include "utils.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <unistd.h>

#include <array>
#include <cstddef>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <string>

namespace intel::dcap::poe::eval {

// --- FileIOTest fixture ---
class FileIOTest : public ::testing::Test {
protected:
    std::filesystem::path tmp_dir;

    void SetUp() override {
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        tmp_dir          = std::filesystem::temp_directory_path() /
                  ("poe_tool_ut_" + std::to_string(::getpid()) + "_" + (info ? info->name() : "test"));
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
    }

    void TearDown() override { std::filesystem::remove_all(tmp_dir); }

    [[nodiscard]] std::string path(const std::string& name) const { return (tmp_dir / name).string(); }
};

// --- read_file ---
TEST_F(FileIOTest, ReadFile_NonExistentPathThrows) {
    try {
        (void)read_file(path("no_such_file.bin"));
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("File not found"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_DirectoryThrows) {
    try {
        (void)read_file(tmp_dir.string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Not a regular file"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_EmptyFileThrows) {
    const std::string empty_path = path("empty.bin");
    std::ofstream(empty_path).close();  // create empty file

    try {
        (void)read_file(empty_path);
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("File is empty"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_ValidBinaryContentRoundTrips) {
    const std::string file_path                  = path("data.bin");
    const std::array<unsigned char, 8> raw_bytes = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04};

    {
        std::ofstream out(file_path, std::ios::binary);
        out.write(reinterpret_cast<const char*>(raw_bytes.data()), static_cast<std::streamsize>(raw_bytes.size()));
    }

    const auto result = read_file(file_path);
    ASSERT_EQ(result.size(), raw_bytes.size());
    for (std::size_t i = 0; i < raw_bytes.size(); ++i) {
        EXPECT_EQ(result[i], static_cast<std::byte>(raw_bytes[i])) << "Mismatch at byte " << i;
    }
}

}  // namespace intel::dcap::poe::eval
