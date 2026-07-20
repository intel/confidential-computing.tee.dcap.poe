/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::test {

// Reads a binary fixture file from poe-shared/test/data/ (or a subdirectory of it) and
// returns its contents as a byte vector. `relative_path` is resolved against the data
// directory, e.g. load_test_data("corim_matched_kid_signed.cbor").
//
// Throws std::runtime_error (naming the resolved path) if the file cannot be opened.
std::vector<std::byte> load_test_data(std::string_view relative_path);

}  // namespace intel::dcap::poe::test
