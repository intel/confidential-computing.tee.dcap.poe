/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "file_utils.h"
#include "temp_dir.h"

#include <gtest/gtest.h>

#include <array>
#include <cstdint>
#include <cstddef>
#include <filesystem>
#include <span>
#include <string>
#include <stdexcept>
#include <vector>

namespace intel::dcap::poe::shared {

namespace {

class FileUtilsTest : public ::testing::Test {
protected:
    test::TempDir temp_dir;
};

TEST_F(FileUtilsTest, ReadFilePreservesExactBytesAndEmptyFiles) {
    const auto path = temp_dir / "bytes.bin";
    const std::array<std::byte, 6> expected{std::byte{0x00}, std::byte{0x01}, std::byte{0x7f},
                                            std::byte{0x80}, std::byte{0xfe}, std::byte{0xff}};
    write_file(path, expected);

    EXPECT_EQ(read_file(path), std::vector<std::byte>(expected.begin(), expected.end()));

    const auto empty_path = temp_dir / "empty.bin";
    write_file(empty_path, std::span<const std::byte>{});
    EXPECT_TRUE(read_file(empty_path).empty());
}

TEST_F(FileUtilsTest, ReadFileCanRequireNonEmptyContent) {
    const auto non_empty_path = temp_dir / "non-empty.bin";
    const auto empty_path     = temp_dir / "empty.bin";
    write_file(non_empty_path, "content");
    write_file(empty_path, "");

    EXPECT_EQ(read_file<std::string>(non_empty_path, NO_FILE_SIZE_LIMIT, /*not_empty=*/true), "content");

    try {
        (void)read_file(empty_path, NO_FILE_SIZE_LIMIT, /*not_empty=*/true);
        FAIL() << "read_file should reject empty content when requested";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("read_file"), std::string::npos);
        EXPECT_NE(message.find("file is empty"), std::string::npos);
        EXPECT_NE(message.find(empty_path.string()), std::string::npos);
    }
}

TEST_F(FileUtilsTest, ReadFileReportsOpenFailuresWithContext) {
    const auto missing_path = temp_dir / "missing.bin";
    try {
        (void)read_file(missing_path);
        FAIL() << "read_file should report an open failure for a missing path";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("read"), std::string::npos);
        EXPECT_NE(message.find(missing_path.string()), std::string::npos);
    }

    try {
        (void)read_file(temp_dir.path());
        FAIL() << "read_file should report an open failure for a directory";
    } catch (const std::runtime_error& error) {
        EXPECT_NE(std::string(error.what()).find(temp_dir.path().string()), std::string::npos);
    }
}

TEST_F(FileUtilsTest, BoundedReadUsesInclusiveLimitAndAllowsEmptyFiles) {
    const auto path = temp_dir / "bounded.bin";
    write_file(path, "012345");
    const auto expected = std::vector<std::byte>{std::byte{'0'}, std::byte{'1'}, std::byte{'2'},
                                                 std::byte{'3'}, std::byte{'4'}, std::byte{'5'}};

    EXPECT_EQ(read_file(path, expected.size()), expected);

    const auto empty_path = temp_dir / "empty-bounded.bin";
    write_file(empty_path, "");
    EXPECT_TRUE(read_file(empty_path, 0).empty());

    try {
        (void)read_file(path, expected.size() - 1);
        FAIL() << "bounded read should reject an oversized file";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("read"), std::string::npos);
        EXPECT_NE(message.find(path.string()), std::string::npos);
    }
}

TEST_F(FileUtilsTest, BinaryWriteTruncatesExistingFile) {
    const auto path = temp_dir / "output.bin";
    write_file(path, "old contents");
    const std::array<std::byte, 2> expected{std::byte{0xaa}, std::byte{0xbb}};

    write_file(path, expected);

    EXPECT_EQ(read_file(path), std::vector<std::byte>(expected.begin(), expected.end()));
}

TEST_F(FileUtilsTest, WriteFileCreatesFileAndRejectsMissingParents) {
    const auto path = temp_dir / "output.txt";
    const std::array<std::byte, 3> expected{std::byte{'n'}, std::byte{'e'}, std::byte{'w'}};
    write_file(path, expected);

    EXPECT_EQ(read_file(path), std::vector<std::byte>(expected.begin(), expected.end()));

    const auto missing_parent_path = temp_dir / "missing" / "output.txt";
    try {
        write_file(missing_parent_path, expected);
        FAIL() << "write_file should not create parent directories";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("write_file"), std::string::npos);
        EXPECT_NE(message.find(missing_parent_path.string()), std::string::npos);
    }
    EXPECT_FALSE(std::filesystem::exists(temp_dir / "missing"));
}

TEST_F(FileUtilsTest, WriteFileReportsOpenFailuresWithContext) {
    const std::array<std::byte, 1> contents{std::byte{'x'}};
    try {
        write_file(temp_dir.path(), contents);
        FAIL() << "write_file should report an open failure for a directory";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("write_file"), std::string::npos);
        EXPECT_NE(message.find(temp_dir.path().string()), std::string::npos);
    }
}

TEST_F(FileUtilsTest, WriteFileFollowsSymlinkToRegularFile) {
    const auto target = temp_dir / "target.bin";
    const auto link   = temp_dir / "link.bin";
    write_file(target, "old");
    std::filesystem::create_symlink(target, link);

    const std::array<std::byte, 3> expected{std::byte{'n'}, std::byte{'e'}, std::byte{'w'}};
    write_file(link, expected);

    EXPECT_EQ(read_file(target), std::vector<std::byte>(expected.begin(), expected.end()));
}

TEST_F(FileUtilsTest, TypedReadsPreserveBytesForEveryOwningRepresentation) {
    const auto path = temp_dir / "typed.bin";
    const std::array<std::byte, 6> expected_bytes{std::byte{0x00}, std::byte{0x01}, std::byte{0x7f},
                                                  std::byte{0x80}, std::byte{0xfe}, std::byte{0xff}};
    const std::string expected_string("\0\x01\x7f\x80\xfe\xff", expected_bytes.size());
    const std::vector<std::uint8_t> expected_uint8{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff};
    write_file(path, expected_bytes);

    EXPECT_EQ(read_file<std::string>(path), expected_string);
    EXPECT_EQ(read_file<std::vector<std::byte>>(path),
              std::vector<std::byte>(expected_bytes.begin(), expected_bytes.end()));
    EXPECT_EQ(read_file<std::vector<std::uint8_t>>(path), expected_uint8);

    EXPECT_EQ(read_file<std::string>(path, expected_bytes.size()), expected_string);
    EXPECT_EQ(read_file<std::vector<std::byte>>(path, expected_bytes.size()),
              std::vector<std::byte>(expected_bytes.begin(), expected_bytes.end()));
    EXPECT_EQ(read_file<std::vector<std::uint8_t>>(path, expected_bytes.size()), expected_uint8);

    const auto empty_path = temp_dir / "typed-empty.bin";
    write_file(empty_path, std::span<const std::byte>{});
    EXPECT_TRUE(read_file<std::string>(empty_path).empty());
    EXPECT_TRUE(read_file<std::vector<std::byte>>(empty_path).empty());
    EXPECT_TRUE(read_file<std::vector<std::uint8_t>>(empty_path).empty());
}

TEST_F(FileUtilsTest, TypedReadsRetainCommonDiagnosticContext) {
    const auto missing_path = temp_dir / "typed-missing.bin";
    try {
        (void)read_file<std::string>(missing_path);
        FAIL() << "typed read should reject a missing path";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("read_file"), std::string::npos);
        EXPECT_NE(message.find(missing_path.string()), std::string::npos);
    }

    const auto path = temp_dir / "typed-bounded.bin";
    write_file(path, std::string_view{"012345"});
    try {
        (void)read_file<std::vector<std::uint8_t>>(path, 5);
        FAIL() << "typed bounded read should reject an oversized file";
    } catch (const std::runtime_error& error) {
        const std::string message = error.what();
        EXPECT_NE(message.find("read_file"), std::string::npos);
        EXPECT_NE(message.find(path.string()), std::string::npos);
    }
}

TEST_F(FileUtilsTest, WritesSupportStringsUint8ArraysVectorsAndSpans) {
    const auto string_path = temp_dir / "typed-string.txt";
    const std::string expected_string("before\0after", 12);
    write_file(string_path, std::string_view{expected_string});
    EXPECT_EQ(read_file<std::string>(string_path), expected_string);

    const std::array<std::uint8_t, 4> expected_uint8{0x00, 0x7f, 0x80, 0xff};
    const auto array_path = temp_dir / "typed-array.bin";
    write_file(array_path, expected_uint8);
    EXPECT_EQ(read_file<std::vector<std::uint8_t>>(array_path),
              std::vector<std::uint8_t>(expected_uint8.begin(), expected_uint8.end()));

    const std::vector<std::uint8_t> expected_vector{0x10, 0x20, 0x30};
    const auto vector_path = temp_dir / "typed-vector.bin";
    write_file(vector_path, expected_vector);
    EXPECT_EQ(read_file<std::vector<std::uint8_t>>(vector_path), expected_vector);

    const auto span_path = temp_dir / "typed-span.bin";
    write_file(span_path, std::span<const std::uint8_t>{expected_uint8});
    EXPECT_EQ(read_file<std::vector<std::uint8_t>>(span_path),
              std::vector<std::uint8_t>(expected_uint8.begin(), expected_uint8.end()));
}

}  // namespace

}  // namespace intel::dcap::poe::shared
