/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <span>
#include <string>

namespace intel::dcap::poe::shared {

/**
 * Conversion of a binary span to a hexadecimal string.
 * Supports uppercase or lowercase output.
 */
[[nodiscard]] std::string bytes_to_hex(std::span<const std::byte> bytes, bool uppercase = false);

}  // namespace intel::dcap::poe::shared
