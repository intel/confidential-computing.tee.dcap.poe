/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "atomic_file.h"

#include <gtest/gtest.h>

#include <sys/stat.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace intel::dcap::poe::gen;

namespace {

class AtomicFileTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    void SetUp() override {
        tmpDir = std::filesystem::temp_directory_path() / "poe_atomic_file_test";
        std::filesystem::remove_all(tmpDir);
        std::filesystem::create_directories(tmpDir);
    }
    void TearDown() override {
        std::filesystem::remove_all(tmpDir);
    }

    static std::vector<uint8_t> read_file(const std::string& p) {
        std::ifstream f(p, std::ios::binary | std::ios::ate);
        if (!f.good()) {
            throw std::runtime_error("read_file: failed to open " + p);
        }
        const auto sz = static_cast<size_t>(f.tellg());
        f.seekg(0);
        std::vector<uint8_t> buf(sz);
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(sz));
        return buf;
    }
    static mode_t mode_of(const std::string& p) {
        struct stat st{};
        EXPECT_EQ(::stat(p.c_str(), &st), 0);
        return st.st_mode & 07777;
    }
};

}  // namespace

TEST_F(AtomicFileTest, WritesBytesAndLeavesNoTempBehind) {
    const auto out = (tmpDir / "out.bin").string();
    const std::vector<uint8_t> data{0x01, 0x02, 0x03, 0xff};
    atomic_write_file(out, data);

    EXPECT_TRUE(std::filesystem::exists(out));
    EXPECT_FALSE(std::filesystem::exists(out + ".tmp"));
    EXPECT_EQ(read_file(out), data);
}

TEST_F(AtomicFileTest, NewFile_DefaultsToOwnerOnly0600) {
    const auto out = (tmpDir / "new.bin").string();
    atomic_write_file(out, {0x42});
    // After umask, the effective mode is (0600 & ~umask). Whatever the user's
    // umask, the result must not include any group/world bits.
    const mode_t m = mode_of(out);
    EXPECT_EQ(m & 0077, 0u) << "new file leaked group/world bits: 0" << std::oct << m;
}

TEST_F(AtomicFileTest, ExistingFile_PreservesMode) {
    const auto out = (tmpDir / "existing.bin").string();

    // Pre-create with a deliberately broader mode.
    {
        std::ofstream f(out);
        f << "old";
    }
    ASSERT_EQ(::chmod(out.c_str(), 0644), 0);
    ASSERT_EQ(mode_of(out), 0644u);

    atomic_write_file(out, {0xaa, 0xbb, 0xcc});

    EXPECT_EQ(mode_of(out), 0644u) << "atomic_write_file silently re-narrowed an existing file's mode";
    EXPECT_EQ(read_file(out), (std::vector<uint8_t>{0xaa, 0xbb, 0xcc}));
}

TEST_F(AtomicFileTest, ExistingFile_PreservesUnusualMode) {
    const auto out = (tmpDir / "ug.bin").string();
    {
        std::ofstream f(out);
        f << "x";
    }
    ASSERT_EQ(::chmod(out.c_str(), 0640), 0);
    atomic_write_file(out, {0x01});
    EXPECT_EQ(mode_of(out), 0640u);
}

TEST_F(AtomicFileTest, OutputPathIsDirectory_Throws) {
    EXPECT_THROW(atomic_write_file(tmpDir.string(), {0x00}), std::runtime_error);
}

TEST_F(AtomicFileTest, OpenFailsInNonexistentDir_MessageMentionsPath) {
    // The destination directory does not exist, so opening the .tmp file
    // fails with ENOENT. The diagnostic must include the failing path.
    const auto out = (tmpDir / "nope" / "out.bin").string();
    try {
        atomic_write_file(out, {0x01, 0x02});
        FAIL() << "expected throw";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find(out), std::string::npos)
            << "error message does not contain destination path: " << msg;
    }
}
