/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

/**
 * @brief Read an entire binary file into a byte buffer.
 * @throws std::runtime_error if the file does not exist, is not a regular
 *         file, is empty, or cannot be read.
 */
[[nodiscard]] std::vector<std::byte> read_file(const std::string& path);

}  // namespace intel::dcap::poe::eval
