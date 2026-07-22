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
#include "utils.h"

#include <cstdint>
#include <ctime>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::gen {

[[nodiscard]] std::optional<std::string> retrievePIIDAndPRIDsFromPM(std::string_view filename,
                                                                     bool includeDeviceIds = true);

[[nodiscard]] std::optional<std::string> retrievePIIDFromCert(std::string_view filename);

[[nodiscard]] std::optional<std::string> retrievePIIDFromQuote(std::string_view filename);

// Intel SGX/TDX Quote header: the version is a little-endian uint16 at byte
// offset 0. `header` must reference at least 2 bytes (caller-checked).
[[nodiscard]] inline std::uint16_t read_quote_version(std::string_view header) {
    return static_cast<std::uint16_t>(
        static_cast<unsigned char>(header[0]) |
        (static_cast<unsigned char>(header[1]) << 8));
}

// Quote header versions this tool supports.
[[nodiscard]] inline constexpr bool is_supported_quote_version(std::uint16_t version) {
    return version == 3 || version == 4 || version == 5;
}

// Read an entire regular file into memory as raw bytes. Enforces the
// project-wide 20 MB size cap. Throws std::runtime_error on any failure
// (missing file, wrong type, empty, too large, I/O error).
[[nodiscard]] std::vector<uint8_t> read_file_bytes(const std::string& path);

// Thin adapter over poe-shared's bytes_to_hex
[[nodiscard]] inline std::string bytes_to_hex(const std::vector<uint8_t>& bytes, bool upper = true) {
    return intel::dcap::poe::shared::bytes_to_hex(
        std::as_bytes(std::span<const uint8_t>(bytes)), upper);
}

// Default output path for a final signed CoRIM: strip the input's extension
// and append ".signed.corim.cbor" (e.g. poe.ctx.cbor -> poe.signed.corim.cbor).
// Shared by cat-sig, sign, and issue.
[[nodiscard]] std::string default_signed_corim_path_from_input(const std::string& input_file);

}  // namespace intel::dcap::poe::gen
