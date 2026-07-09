/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utility.h"

#include <span>
#include <stdexcept>
#include <iomanip>
#include <sstream>
#include <chrono>
#include <ctime>

namespace intel::dcap::poe::eval_lib {

bool is_valid_piid_length(std::size_t length) {
    switch (length) {
        case 16:
            return true;
        case 32:
            return true;
        default:
            return false;
    }
}

std::string bytes_to_piid(std::span<const std::byte> bytes) {
    if (!is_valid_piid_length(bytes.size())) {
        throw std::runtime_error("PIID must be 16 or 32 bytes, got " + std::to_string(bytes.size()));
    }

    std::ostringstream oss;
    oss << std::hex << std::uppercase << std::setfill('0');
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        oss << std::setw(2) << std::to_integer<unsigned>(bytes[i]);
    }
    return oss.str();
}

std::chrono::system_clock::time_point asn1_time_to_time_point(const ASN1_TIME* time) {
    if (!time) {
        return {};
    }

    struct tm tm_val{};
    if (ASN1_TIME_to_tm(time, &tm_val) != 1) {
        return {};
    }

    time_t t = timegm(&tm_val);
    if (t == -1) {
        return {};
    }

    return std::chrono::system_clock::from_time_t(t);
}

}  // namespace intel::dcap::poe::eval_lib
