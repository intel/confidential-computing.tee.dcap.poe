/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

namespace intel::tools::poe {

// ─── Spec-derived constants ───────────────────────────────────────────────────

// Maximum allowed size of platform_identifiers.json (1 MiB is far above any
// legitimate input — the file produced by `extract` is < 1 KiB).
inline constexpr std::uintmax_t kMaxJsonInputBytes = 1024UL * 1024UL;

// Highest `syntaxVersion` of platform_identifiers.json understood by this
// build of `generate`. Newer minor versions are accepted with a warning;
// newer major versions are fatal (per README parsing guidance).
inline constexpr int kMaxSupportedSyntaxVersion = 1;

// Per the PoE spec, the platformInstanceId is either:
//   * 16 bytes — legacy (current SGX/PCK platforms), or
//   * 32 bytes — CoEV (future Confidential-Compute platforms).
inline constexpr size_t kPiidLenLegacy = 16;
inline constexpr size_t kPiidLenCoEV   = 32;

// Per the PoE spec, the COSE `kid` is the SHA-384 of the signing public key.
// SHA-384 = 48 bytes → 96 hex chars on the CLI / config.
inline constexpr size_t kKidLenBytes = 48;

// ─── Types ────────────────────────────────────────────────────────────────────

struct PlatformIdentifiers {
    std::vector<uint8_t> piid;
};

// ─── Functions ────────────────────────────────────────────────────────────────

// Convert a hex string (either upper- or lower-case) to binary bytes.
// Throws std::invalid_argument on bad input.
std::vector<uint8_t> hex_to_bytes(std::string_view hex);

// Parse ISO-8601 date/datetime string to UTC time_t.
// Accepted formats: "YYYY-MM-DD" or "YYYY-MM-DDTHH:MM:SSZ".
// Throws std::invalid_argument on bad input.
std::time_t parse_iso_date(const std::string& s);

// Decode a hex-encoded `kid` into raw bytes. Per the PoE spec the kid is
// SHA-384(public-key) → exactly 48 bytes (96 hex chars).
// Throws std::invalid_argument on wrong length or bad hex.
std::vector<uint8_t> decode_kid(const std::string& kid_hex);

// Parse and validate platform_identifiers.json from the given path.
// Throws std::runtime_error on any parse / validation error.
PlatformIdentifiers parse_platform_identifiers(const std::string& path);

}  // namespace intel::tools::poe
