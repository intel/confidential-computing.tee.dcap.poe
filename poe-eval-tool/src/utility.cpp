/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utility.h"

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

std::vector<std::byte> read_file(const std::string& path) {
    std::filesystem::path p(path);
    if (!std::filesystem::exists(p)) {
        throw std::runtime_error("File not found: " + path);
    }
    if (!std::filesystem::is_regular_file(p)) {
        throw std::runtime_error("Not a regular file: " + path);
    }

    std::ifstream file(p, std::ios::binary | std::ios::ate);
    if (!file) {
        throw std::runtime_error("Cannot open file: " + path);
    }

    const auto file_size = file.tellg();
    if (file_size <= 0) {
        throw std::runtime_error("File is empty: " + path);
    }
    const auto size = static_cast<std::streamsize>(file_size);

    std::vector<std::byte> buf(static_cast<std::size_t>(size));
    file.seekg(0);
    file.read(reinterpret_cast<char*>(buf.data()), size);
    if (!file) {
        throw std::runtime_error("Failed to read file: " + path);
    }
    return buf;
}

}  // namespace intel::dcap::poe::eval
