/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * RATIONALE:
 * We have custom-implemented this formatting utility because our target compiler
 * is GCC 11.4, which does not fully support the C++20 standard library's <format> header.
 *
 * SUPPORTED FEATURES:
 * - Simple replacement placeholders, such as "{}" (prints values directly; booleans print as "true" or "false").
 * - Hexadecimal formatting via "{:x}" and "{:X}" (converts integers and pointers to lowercase/uppercase hex).
 * - Double-brace escaping via "{{" and "}}" (which print as single literal '{' and '}').
 */

#pragma once

#include <string>
#include <string_view>
#include <sstream>
#include <type_traits>
#include <utility>
#include <chrono>

namespace intel::dcap::poe::shared {

namespace detail {

template <typename T>
void format_value_to_stream(std::ostringstream& oss, const T& value, std::string_view specifier) {
    if constexpr (std::is_convertible_v<T, std::string_view>) {
        oss << std::string_view(value);
        return;
    }

    std::ios::fmtflags flags = oss.flags();
    oss << std::boolalpha;

    if (specifier == "x") {
        oss << std::hex;
    } else if (specifier == "X") {
        oss << std::hex << std::uppercase;
    }

    oss << value;
    oss.flags(flags);
}

bool find_next_placeholder(std::string_view fmt, std::size_t start_pos, std::size_t& placeholder_pos,
                           std::size_t& placeholder_len, std::string_view& specifier, std::ostringstream& oss);

inline void format_impl(std::string_view fmt, std::ostringstream& oss, std::size_t& last_pos) {
    std::size_t placeholder_pos = 0;
    std::size_t placeholder_len = 0;
    std::string_view specifier;

    while (find_next_placeholder(fmt, last_pos, placeholder_pos, placeholder_len, specifier, oss)) {
        last_pos = placeholder_pos + placeholder_len;
    }
}

template <typename T, typename... Args>
void format_impl(std::string_view fmt, std::ostringstream& oss, std::size_t& last_pos, T&& val, Args&&... args) {
    std::size_t placeholder_pos = 0;
    std::size_t placeholder_len = 0;
    std::string_view specifier;

    if (!find_next_placeholder(fmt, last_pos, placeholder_pos, placeholder_len, specifier, oss)) {
        return;
    }

    format_value_to_stream(oss, std::forward<T>(val), specifier);
    last_pos = placeholder_pos + placeholder_len;
    format_impl(fmt, oss, last_pos, std::forward<Args>(args)...);
}

}  // namespace detail

/**
 * Note: This function does not perform any validation of the format string;
 * it is very permissive. Extra arguments are ignored, and missing arguments
 * are treated as empty.
 */
template <typename... Args>
std::string format(std::string_view fmt, Args&&... args) {
    std::ostringstream oss;
    std::size_t last_pos = 0;
    detail::format_impl(fmt, oss, last_pos, std::forward<Args>(args)...);
    return oss.str();
}

std::string format_utc_timestamp(std::chrono::system_clock::time_point tp);

}  // namespace intel::dcap::poe::shared
