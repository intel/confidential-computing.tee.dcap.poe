/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "quote_parser/quote_parser.h"

#include <span>

namespace intel::dcap::poe::shared {

[[nodiscard]] std::span<const std::byte> extract_certification_data_v3(std::span<const std::byte> quote_bytes,
                                                                       std::size_t payload_offset);
[[nodiscard]] Quote parse_quote_v3(std::span<const std::byte> quote_bytes);

}  // namespace intel::dcap::poe::shared
