/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cxxopts.hpp>

#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

[[nodiscard]] inline bool has_option(const cxxopts::ParseResult& result, const std::string& option) {
    return result.count(option) > 0;
}

template <typename T>
[[nodiscard]] inline std::optional<T> get_option(const cxxopts::ParseResult& result, const std::string& option) {
    if (!has_option(result, option)) {
        return std::nullopt;
    }

    return result[option].as<T>();
}

}  // namespace intel::dcap::poe::eval
