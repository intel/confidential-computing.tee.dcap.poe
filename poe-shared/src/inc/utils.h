/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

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

}  // namespace intel::dcap::poe::shared
