/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <span>
#include <stdexcept>
#include <time.h>  // strptime, timegm (POSIX, not in <ctime>)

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

std::time_t parse_iso_date(const std::string& s) {
    std::tm tm      = {};
    const char* end = strptime(s.c_str(), "%Y-%m-%dT%H:%M:%SZ", &tm);
    if (!end || *end != '\0') {
        // POSIX allows strptime to partially populate `tm` on failure; reset
        // before the fallback so leftover hour/min/sec cannot leak through.
        tm  = {};
        end = strptime(s.c_str(), "%Y-%m-%d", &tm);
        if (!end || *end != '\0') {
            throw std::invalid_argument("Invalid date format '" + s + "', expected YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ");
        }
    }
    // Snapshot the requested calendar fields so we can detect silent
    // normalisation by timegm() (e.g. 2026-02-31 -> 2026-03-03).
    const int req_year = tm.tm_year;
    const int req_mon  = tm.tm_mon;
    const int req_mday = tm.tm_mday;

    // tm_isdst is irrelevant for timegm() (always UTC); leave at default 0.
    const std::time_t t = timegm(&tm);
    if (t == static_cast<std::time_t>(-1)) {
        throw std::invalid_argument("Date '" + s + "' is out of representable range");
    }

    std::tm round_trip{};
    if (gmtime_r(&t, &round_trip) == nullptr || round_trip.tm_year != req_year || round_trip.tm_mon != req_mon ||
        round_trip.tm_mday != req_mday) {
        throw std::invalid_argument("Invalid calendar date '" + s + "'");
    }
    return t;
}

}  // namespace intel::dcap::poe::shared
