/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace intel::dcap::poe::test {

// Temporarily sets or unsets a process environment variable and restores its prior state when
// the scope ends. The value is absent when `value` is std::nullopt.
class ScopedEnvVar {
public:
    ScopedEnvVar(std::string_view name, std::optional<std::string_view> value);
    ~ScopedEnvVar() noexcept;

    ScopedEnvVar(const ScopedEnvVar&)            = delete;
    ScopedEnvVar& operator=(const ScopedEnvVar&) = delete;

private:
    std::string name_;
    std::optional<std::string> old_value_;
};

}  // namespace intel::dcap::poe::test
