/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utility.h"
#include "temp_dir.h"
#include "utils.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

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
    test::TempDir tmp_dir;
};

// --- read_file ---
TEST_F(FileIOTest, ReadFile_NonExistentPathThrows) {
    try {
        (void)read_file((tmp_dir / "no_such_file.bin").string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("File not found"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_DirectoryThrows) {
    try {
        (void)read_file(tmp_dir.path().string());
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("Not a regular file"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_EmptyFileThrows) {
    const std::string empty_path = (tmp_dir / "empty.bin").string();
    std::ofstream(empty_path).close();  // create empty file

    try {
        (void)read_file(empty_path);
        FAIL() << "Expected std::runtime_error";
    } catch (const std::runtime_error& ex) {
        EXPECT_NE(std::string(ex.what()).find("File is empty"), std::string::npos);
    }
}

TEST_F(FileIOTest, ReadFile_ValidBinaryContentRoundTrips) {
    const std::string file_path                  = (tmp_dir / "data.bin").string();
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
