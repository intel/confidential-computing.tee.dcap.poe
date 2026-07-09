/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "format.h"

#include <ctime>

namespace intel::dcap::poe::shared {

namespace detail {

bool find_next_placeholder(std::string_view fmt, std::size_t start_pos, std::size_t& placeholder_pos,
                           std::size_t& placeholder_len, std::string_view& specifier, std::ostringstream& oss) {
    std::size_t pos = start_pos;
    while (pos < fmt.size()) {
        std::size_t brace = fmt.find_first_of("{}", pos);
        if (brace == std::string_view::npos) {
            oss << fmt.substr(pos);
            return false;
        }

        oss << fmt.substr(pos, brace - pos);

        if (fmt[brace] == '{') {
            if (brace + 1 < fmt.size() && fmt[brace + 1] == '{') {
                // Escaped brace
                oss << '{';
                pos = brace + 2;
                continue;
            }

            std::size_t close = fmt.find('}', brace);
            if (close == std::string_view::npos) {
                // Unmatched brace, we just let it through
                oss << '{';
                pos = brace + 1;
                continue;
            }

            placeholder_pos = brace;
            placeholder_len = close - brace + 1;

            std::string_view spec = fmt.substr(brace + 1, close - brace - 1);
            if (!spec.empty() && spec[0] == ':') {
                spec.remove_prefix(1);
            }
            specifier = spec;
            return true;
        }

        // fmt[brace] == '}'
        if (brace + 1 < fmt.size() && fmt[brace + 1] == '}') {
            // Escaped brace
            oss << '}';
            pos = brace + 2;
            continue;
        }

        // Unmatched brace, we just let it through
        oss << '}';
        pos = brace + 1;
    }
    return false;
}

}  // namespace detail

std::string format_utc_timestamp(std::chrono::system_clock::time_point tp) {
    std::time_t t = std::chrono::system_clock::to_time_t(tp);
    std::tm tm_buf;
    if (gmtime_r(&t, &tm_buf) == nullptr) {
        return "";
    }
    char buf[64];
    std::size_t len = std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    return std::string(buf, len);
}

}  // namespace intel::dcap::poe::shared
