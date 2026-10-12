/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::test {

// Reads a binary fixture file from poe-shared/test/data/ (or a subdirectory of it) and
// returns its contents as a byte vector. `relative_path` is resolved against the data
// directory, e.g. load_test_data("corim_matched_kid_signed.cbor").
//
// Throws std::invalid_argument for invalid source paths and std::runtime_error (naming the
// resolved path) if the file cannot be read.
std::vector<std::byte> load_test_data(std::string_view relative_path);

// Reads a text fixture and returns its non-empty LF-delimited lines.
std::vector<std::string> load_test_data_lines(std::string_view relative_path);

// Copies a binary fixture from poe-shared/test/data/ (or a subdirectory of it) to destination
// and returns the destination path.
//
// Throws std::invalid_argument for invalid source paths and std::filesystem::filesystem_error for
// destination, source, parent-directory, or copy failures.
std::filesystem::path copy_test_data(std::string_view relative_path, const std::filesystem::path& destination);

}  // namespace intel::dcap::poe::test
