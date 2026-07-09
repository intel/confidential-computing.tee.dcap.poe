/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <ctime>
#include <span>
#include <string>

namespace intel::dcap::poe::shared {

/**
 * Conversion of a binary span to a hexadecimal string.
 * Supports uppercase or lowercase output.
 */
[[nodiscard]] std::string bytes_to_hex(std::span<const std::byte> bytes, bool uppercase = false);

/**
 * Parse ISO-8601 date/datetime string to UTC time_t.
 * Accepted formats: "YYYY-MM-DD" or "YYYY-MM-DDTHH:MM:SSZ".
 * Throws std::invalid_argument on bad input.
 */
std::time_t parse_iso_date(const std::string& s);

}  // namespace intel::dcap::poe::shared
