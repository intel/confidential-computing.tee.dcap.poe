/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/file_provider.h"
#include "constants.h"
#include "file_utils.h"
#include "temp_dir.h"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <filesystem>
#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

constexpr std::string_view ID_ONE   = "00112233445566778899AABBCCDDEEFF";
constexpr std::string_view ID_TWO   = "112233445566778899AABBCCDDEEFF00";
constexpr std::string_view ID_THREE = "2233445566778899AABBCCDDEEFF0011";
constexpr std::string_view ID_FOUR  = "33445566778899AABBCCDDEEFF001122";

[[nodiscard]] std::vector<DeviceId> make_request(std::initializer_list<std::string_view> texts) {
    std::vector<DeviceId> request;
    request.reserve(texts.size());
    for (const auto text : texts)
        request.push_back(DeviceId::parse(text));
    return request;
}

[[nodiscard]] std::string comment_inventory(std::size_t size) {
    std::string content;
    content.reserve(size);
    while (content.size() + 2U <= size)
        content.append("#\n");
    if (content.size() < size) content.push_back('#');
    return content;
}

class FileProviderTest : public ::testing::Test {
protected:
    test::TempDir temp_dir;

    [[nodiscard]] std::filesystem::path write_inventory(std::string_view content,
                                                        std::string_view name = "inventory.txt") const {
        const auto path = temp_dir / std::filesystem::path{name};
        shared::write_file(path, content);
        return path;
    }

    void expect_input_error(std::string_view content) const {
        const auto path = write_inventory(content);
        FileProvider provider{path};
        const auto request = make_request({ID_ONE});

        try {
            (void)provider.verify(request);
            FAIL() << "expected input inventory error";
        } catch (const FileProviderError& error) {
            EXPECT_EQ(error.exit_code(), ExitCode::Input);
        }
    }

    void expect_operational_error(const std::filesystem::path& path) const {
        FileProvider provider{path};
        const auto request = make_request({ID_ONE});

        try {
            (void)provider.verify(request);
            FAIL() << "expected operational inventory error";
        } catch (const FileProviderError& error) {
            EXPECT_EQ(error.exit_code(), ExitCode::Operational);
        }
    }
};

TEST_F(FileProviderTest, ValidSortedInventoryPreservesRequestOrderAndRepeatedRequests) {
    const auto path = write_inventory(std::string{ID_ONE} + "\n" + std::string{ID_THREE} + "\n");
    const FileProvider provider{path};
    const auto request = make_request({ID_THREE, ID_TWO, ID_THREE, ID_ONE});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, false, true, true}));
}

TEST_F(FileProviderTest, DuplicateInventoryEntriesRemainValid) {
    const auto path =
        write_inventory(std::string{ID_ONE} + "\n" + std::string{ID_ONE} + "\n" + std::string{ID_TWO} + "\n");
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO, ID_THREE});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, true, false}));
}

TEST_F(FileProviderTest, FinalUnterminatedLineIsAccepted) {
    const auto path = write_inventory(std::string{ID_ONE} + "\n" + std::string{ID_TWO});
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, true}));
}

TEST_F(FileProviderTest, AcceptsLfCrLfAndTrailingSpaceTabAndCarriageReturn) {
    const auto path = write_inventory(std::string{ID_ONE} + " \t\r\n" + std::string{ID_TWO} + "\r\n" +
                                      std::string{ID_THREE} + "\n" + std::string{ID_FOUR} + " \t\r");
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO, ID_THREE, ID_FOUR});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, true, true, true}));
}

TEST_F(FileProviderTest, IgnoresCommentsBlankLinesAndLinesEmptyAfterTrim) {
    const auto path = write_inventory("# comment with a trailing tab\t\n\n \t \r\n# another comment\r\n" +
                                      std::string{ID_ONE} + "\n");
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, false}));
}

TEST_F(FileProviderTest, EmptyInventoryProducesValidMisses) {
    const auto path = write_inventory("");
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{false, false}));
}

TEST_F(FileProviderTest, EmptyProviderPathIsInput) {
    const FileProvider provider{};
    const auto request = make_request({ID_ONE});

    try {
        (void)provider.verify(request);
        FAIL() << "expected empty inventory path to be rejected";
    } catch (const FileProviderError& error) {
        EXPECT_EQ(error.exit_code(), ExitCode::Input);
    }
}

TEST_F(FileProviderTest, EmptyRequestProducesAnEmptyMembershipVector) {
    const auto path = write_inventory(std::string{ID_ONE} + "\n");
    const FileProvider provider{path};

    EXPECT_TRUE(provider.verify(std::span<const DeviceId>{}).empty());
}

TEST_F(FileProviderTest, RelativeInventoryPathIsAccepted) {
    const auto absolute_path = write_inventory(std::string{ID_ONE} + "\n");
    std::error_code error;
    const auto relative_path = std::filesystem::relative(absolute_path, std::filesystem::current_path(), error);
    ASSERT_FALSE(error) << error.message();
    ASSERT_FALSE(relative_path.is_absolute());

    const FileProvider provider{relative_path};
    const auto request = make_request({ID_ONE, ID_TWO});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, false}));
}

TEST_F(FileProviderTest, AcceptsInventoryAtConfiguredLimit) {
    const auto prefix  = std::string{ID_ONE} + "\n";
    const auto content = prefix + comment_inventory(constants::kMaxDeviceIdInventoryBytes - prefix.size());
    ASSERT_EQ(content.size(), constants::kMaxDeviceIdInventoryBytes);
    const auto path = write_inventory(content, "exact-limit.txt");
    const FileProvider provider{path};
    const auto request = make_request({ID_ONE, ID_TWO});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true, false}));
}

TEST_F(FileProviderTest, RepeatedCallsReturnTheSameMemberships) {
    const auto path = write_inventory(std::string{ID_ONE} + "\n" + std::string{ID_THREE} + "\n");
    const FileProvider provider{path};
    const auto request  = make_request({ID_THREE, ID_TWO, ID_ONE});
    const auto expected = std::vector<bool>{true, false, true};

    EXPECT_EQ(provider.verify(request), expected);
    EXPECT_EQ(provider.verify(request), expected);
}

TEST_F(FileProviderTest, RejectsLowercaseAndMixedCaseEntries) {
    const std::array<std::string_view, 2> invalid_entries{
        "00112233445566778899aabbccddeeff",
        "00112233445566778899AaBbCcDdEeFf",
    };
    for (const auto entry : invalid_entries) {
        SCOPED_TRACE(entry);
        expect_input_error(std::string{entry} + "\n");
    }
}

TEST_F(FileProviderTest, RejectsWrongWidthEntries) {
    const std::array<std::string, 2> invalid_entries{
        std::string{ID_ONE}.substr(0, 31U),
        std::string{ID_ONE} + "0",
    };
    for (const auto& entry : invalid_entries) {
        SCOPED_TRACE(entry.size());
        expect_input_error(entry + "\n");
    }
}

TEST_F(FileProviderTest, RejectsInvalidCharactersPrefixesSeparatorsAndExtraFields) {
    const std::array<std::string, 4> invalid_entries{
        std::string{ID_ONE}.replace(10U, 1U, "G"),
        "0x" + std::string{ID_ONE}.substr(2U),
        "00112233-445566778899AABBCCDDEEFF00",
        std::string{ID_ONE} + " extra",
    };
    for (const auto& entry : invalid_entries) {
        SCOPED_TRACE(entry);
        expect_input_error(entry + "\n");
    }
}

TEST_F(FileProviderTest, RejectsNonAsciiAndNulBytes) {
    std::string non_ascii{ID_ONE};
    non_ascii.append("\xc3\xa9");

    std::string nul_byte{ID_ONE};
    nul_byte.push_back('\0');
    nul_byte.append(ID_TWO);

    const std::array<std::string, 2> invalid_entries{non_ascii, nul_byte};
    for (const auto& entry : invalid_entries) {
        SCOPED_TRACE(entry.size());
        expect_input_error(entry + "\n");
    }
}

TEST_F(FileProviderTest, RejectsLeadingWhitespaceIndentedCommentsAndInlineComments) {
    const std::array<std::string, 3> invalid_entries{
        " " + std::string{ID_ONE},
        "  # indented comment",
        std::string{ID_ONE} + " # inline comment",
    };
    for (const auto& entry : invalid_entries) {
        SCOPED_TRACE(entry);
        expect_input_error(entry + "\n");
    }
}

TEST_F(FileProviderTest, RejectsOrderingViolations) {
    const auto content = std::string{ID_TWO} + "\n" + std::string{ID_ONE} + "\n";

    expect_input_error(content);
}

TEST_F(FileProviderTest, ReportsTheFirstOffendingPhysicalLine) {
    const auto lowercase = std::string{"00112233445566778899aabbccddeeff"};
    const auto later_bad = std::string{ID_ONE}.substr(0, 31U);
    const auto content =
        std::string{"# ignored physical line\n\n"} + std::string{ID_ONE} + "\n" + lowercase + "\n" + later_bad + "\n";
    const auto path = write_inventory(content);
    const FileProvider provider{path};
    const auto request = std::vector<DeviceId>{DeviceId::parse(ID_ONE)};

    try {
        (void)provider.verify(request);
        FAIL() << "expected malformed inventory to throw";
    } catch (const FileProviderError& error) {
        EXPECT_EQ(error.exit_code(), ExitCode::Input);
        EXPECT_STREQ(error.what(), "invalid inventory line 4: 00112233445566778899aabbccddeeff");
    }
}

TEST_F(FileProviderTest, EscapesMalformedLineBytesWithoutRawControls) {
    std::string invalid{"bad\\path"};
    invalid.push_back('\0');
    invalid.push_back('\x01');
    invalid.push_back('\x7f');
    invalid.push_back(static_cast<char>(0x80));
    invalid.push_back(static_cast<char>(0x90));
    invalid += " \t\r";
    const auto path = write_inventory(invalid + "\n");
    const FileProvider provider{path};
    const auto request = std::vector<DeviceId>{DeviceId::parse(ID_ONE)};

    try {
        (void)provider.verify(request);
        FAIL() << "expected malformed inventory to throw";
    } catch (const FileProviderError& error) {
        EXPECT_EQ(error.exit_code(), ExitCode::Input);
        const std::string expected = "invalid inventory line 1: bad\\\\path\\x00\\x01\\x7f\\x80\\x90 \\x09\\x0d";
        EXPECT_STREQ(error.what(), expected.c_str());

        const std::string diagnostic{error.what()};
        EXPECT_EQ(diagnostic.find('\0'), std::string::npos);
        EXPECT_EQ(diagnostic.find('\x01'), std::string::npos);
        EXPECT_EQ(diagnostic.find('\x7f'), std::string::npos);
        EXPECT_EQ(diagnostic.find('\x80'), std::string::npos);
        EXPECT_EQ(diagnostic.find('\t'), std::string::npos);
        EXPECT_EQ(diagnostic.find('\r'), std::string::npos);
    }
}

TEST_F(FileProviderTest, CapsMalformedLineRenderingAt256Bytes) {
    const std::string invalid(300U, 'x');
    const auto path = write_inventory(invalid + "\n");
    const FileProvider provider{path};
    const auto request = std::vector<DeviceId>{DeviceId::parse(ID_ONE)};

    try {
        (void)provider.verify(request);
        FAIL() << "expected malformed inventory to throw";
    } catch (const FileProviderError& error) {
        EXPECT_EQ(error.exit_code(), ExitCode::Input);
        const auto expected = std::string{"invalid inventory line 1: "} + std::string(253U, 'x') + "...";
        EXPECT_STREQ(error.what(), expected.c_str());
        constexpr std::string_view DIAGNOSTIC_PREFIX = "invalid inventory line 1: ";
        const std::string_view diagnostic{error.what()};
        ASSERT_EQ(diagnostic.substr(0, DIAGNOSTIC_PREFIX.size()), DIAGNOSTIC_PREFIX);
        EXPECT_EQ(diagnostic.size() - DIAGNOSTIC_PREFIX.size(), 256U);
    }
}

TEST_F(FileProviderTest, MissingInventoryIsOperational) {
    expect_operational_error(temp_dir / "missing.txt");
}

TEST_F(FileProviderTest, DirectoryInventoryIsOperational) {
    expect_operational_error(temp_dir.path());
}

TEST_F(FileProviderTest, SymlinkToRegularInventoryIsAccepted) {
    const auto target = write_inventory(std::string{ID_ONE} + "\n", "target.txt");
    const auto link   = temp_dir / "regular-link.txt";
    std::error_code error;
    std::filesystem::create_symlink(target, link, error);
    if (error) GTEST_SKIP() << "symlinks are unavailable: " << error.message();

    const FileProvider provider{link};
    const auto request = make_request({ID_ONE});

    EXPECT_EQ(provider.verify(request), (std::vector<bool>{true}));
}

TEST_F(FileProviderTest, DanglingSymlinkInventoryIsOperational) {
    const auto target = temp_dir / "does-not-exist.txt";
    const auto link   = temp_dir / "dangling-link.txt";
    std::error_code error;
    std::filesystem::create_symlink(target, link, error);
    if (error) GTEST_SKIP() << "symlinks are unavailable: " << error.message();

    expect_operational_error(link);
}

TEST_F(FileProviderTest, RejectsInventoryAboveConfiguredLimit) {
    const auto prefix  = std::string{ID_ONE} + "\n";
    const auto content = prefix + comment_inventory(constants::kMaxDeviceIdInventoryBytes + 1U - prefix.size());
    ASSERT_EQ(content.size(), constants::kMaxDeviceIdInventoryBytes + 1U);
    const auto path = write_inventory(content, "over-limit.txt");

    expect_operational_error(path);
}

}  // namespace

}  // namespace intel::dcap::poe::gen
