/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::shared {

/**
 * Returns a byte view over the characters in value.
 *
 * The returned view borrows value's storage, so value must outlive it. No encoding interpretation or validation is
 * performed.
 */
[[nodiscard]] std::span<const std::byte> string_as_bytes(std::string_view value) noexcept;

/**
 * Returns a character view over bytes.
 *
 * The returned view borrows bytes' storage, so bytes must outlive it. No encoding interpretation or validation is
 * performed.
 */
[[nodiscard]] std::string_view bytes_as_string(std::span<const std::byte> bytes) noexcept;

/**
 * Conversion of a binary span to a hexadecimal string.
 * Supports uppercase or lowercase output.
 */
[[nodiscard]] std::string bytes_to_hex(std::span<const std::byte> bytes, bool uppercase = true);

/**
 * Strictly decodes standard padded Base64.
 *
 * Whitespace, URL-safe characters, unpadded input, non-final padding, and non-zero pad bits are rejected.
 */
[[nodiscard]] std::optional<std::vector<std::byte>> decode_base64(std::string_view encoded);

/**
 * Strictly decodes hexadecimal text.
 *
 * Mixed-case hexadecimal digits are accepted; odd-length and invalid input are rejected.
 */
[[nodiscard]] std::optional<std::vector<std::byte>> decode_hex(std::string_view encoded);

/**
 * Converts bytes to an unsigned 8-bit byte vector.
 */
[[nodiscard]] std::vector<std::uint8_t> to_uint8_bytes(std::span<const std::byte> bytes);

}  // namespace intel::dcap::poe::shared
