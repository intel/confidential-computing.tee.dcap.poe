/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/** File: utility.h
 *
 * Description: Definitions of some utility functions
 *
 */

#pragma once
#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace intel::tools::poe {

[[nodiscard]] std::optional<std::string> retrievePIIDAndPRIDsFromPM(std::string_view filename,
                                                                     bool includeDeviceIds = true);

[[nodiscard]] std::optional<std::string> retrievePIIDFromCert(std::string_view filename);

[[nodiscard]] std::optional<std::string> retrievePIIDFromQuote(std::string_view filename);

// Read an entire regular file into memory as raw bytes. Enforces the
// project-wide 20 MB size cap. Throws std::runtime_error on any failure
// (missing file, wrong type, empty, too large, I/O error).
[[nodiscard]] std::vector<uint8_t> read_file_bytes(const std::string& path);

[[nodiscard]] std::string bytes_to_hex(const std::vector<uint8_t>& bytes, bool upper);

[[nodiscard]] std::string iso_utc(std::time_t t);

}  // namespace intel::tools::poe
