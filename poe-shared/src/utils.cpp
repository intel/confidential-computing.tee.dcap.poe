/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <span>

namespace intel::dcap::poe::shared {

std::string bytes_to_hex(std::span<const std::byte> bytes, bool uppercase) {
    std::string hex;
    hex.reserve(bytes.size() * 2);
    const char* digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    for (auto byte : bytes) {
        auto b = static_cast<unsigned char>(byte);
        hex += digits[(b >> 4) & 0x0F];
        hex += digits[b & 0x0F];
    }
    return hex;
}

}  // namespace intel::dcap::poe::shared
