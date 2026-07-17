/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "test_data_loader.h"

#include <filesystem>
#include <fstream>
#include <stdexcept>

#ifndef POE_TEST_DATA_DIR
#error "POE_TEST_DATA_DIR must be defined by the build (see poe-shared/test/CMakeLists.txt)"
#endif

namespace intel::dcap::poe::test {

std::vector<std::byte> load_test_data(std::string_view relative_path) {
    const std::filesystem::path path = std::filesystem::path(POE_TEST_DATA_DIR) / relative_path;

    std::ifstream file(path, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("failed to open test data file: " + path.string());
    }

    const std::streamsize size = file.tellg();
    if (size < 0) {
        throw std::runtime_error("failed to determine size of test data file: " + path.string());
    }
    file.seekg(0, std::ios::beg);

    std::vector<std::byte> data(static_cast<size_t>(size));
    if (size > 0 && !file.read(reinterpret_cast<char*>(data.data()), size)) {
        throw std::runtime_error("failed to read test data file: " + path.string());
    }

    return data;
}

}  // namespace intel::dcap::poe::test
