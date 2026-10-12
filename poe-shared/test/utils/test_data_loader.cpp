/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "test_data_loader.h"
#include "file_utils.h"

#include <algorithm>
#include <filesystem>
#include <string>
#include <system_error>
#include <stdexcept>

#ifndef POE_TEST_DATA_DIR
#error "POE_TEST_DATA_DIR must be defined by the build (see poe-shared/test/CMakeLists.txt)"
#endif

namespace intel::dcap::poe::test {

namespace {

bool is_within_directory(const std::filesystem::path& directory, const std::filesystem::path& path) {
    const std::filesystem::path relative = path.lexically_relative(directory);
    if (relative.empty()) {
        return false;
    }
    for (const auto& component : relative) {
        if (component == "..") {
            return false;
        }
    }
    return true;
}

std::filesystem::path resolve_test_data_path(std::string_view relative_path) {
    const std::filesystem::path path(relative_path);

    if (path.has_root_name() || path.has_root_directory()) {
        throw std::invalid_argument("test data path must be relative: " + path.string());
    }

    const std::filesystem::path source = std::filesystem::path(POE_TEST_DATA_DIR) / path;

    if (!is_within_directory(std::filesystem::weakly_canonical(POE_TEST_DATA_DIR),
                             std::filesystem::weakly_canonical(source))) {
        throw std::invalid_argument("test data path is outside the test-data directory: " + source.string());
    }

    return source;
}

}  // namespace

std::vector<std::byte> load_test_data(std::string_view relative_path) {
    const std::filesystem::path path = resolve_test_data_path(relative_path);
    return shared::read_file(path);
}

std::vector<std::string> load_test_data_lines(std::string_view relative_path) {
    const std::vector<std::byte> bytes = load_test_data(relative_path);
    std::vector<std::string> lines;

    const std::byte newline = std::byte{static_cast<unsigned char>('\n')};
    auto line_begin         = bytes.cbegin();
    while (line_begin != bytes.cend()) {
        const auto line_end = std::find(line_begin, bytes.cend(), newline);
        if (line_begin != line_end) {
            lines.emplace_back(reinterpret_cast<const char*>(&*line_begin), line_end - line_begin);
        }

        line_begin = line_end;
        if (line_begin != bytes.cend()) {
            ++line_begin;
        }
    }

    return lines;
}

std::filesystem::path copy_test_data(std::string_view relative_path, const std::filesystem::path& destination) {
    const std::filesystem::path source = resolve_test_data_path(relative_path);

    if (!std::filesystem::copy_file(source, destination, std::filesystem::copy_options::none)) {
        throw std::filesystem::filesystem_error("copy_test_data: copy failed", source, destination,
                                                std::make_error_code(std::errc::io_error));
    }

    return destination;
}

}  // namespace intel::dcap::poe::test
