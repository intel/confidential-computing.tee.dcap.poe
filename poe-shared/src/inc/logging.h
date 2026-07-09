/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "format.h"
#include <string>
#include <stdexcept>

namespace intel::dcap::poe::shared {

enum class LogLevel {
    kNone  = -1,
    kError = 0,
    kWarn  = 1,
    kInfo  = 2,
    kDebug = 3,
};

// WARNING: Not thread safe
void set_verbosity_level(LogLevel level);
void set_verbosity_level(int verbose_count);

void log_message(LogLevel level, const std::string& message);

}  // namespace intel::dcap::poe::shared

template <typename... Args>
void poe_log(intel::dcap::poe::shared::LogLevel level, std::string_view fmt, Args&&... args) {
    intel::dcap::poe::shared::log_message(level, intel::dcap::poe::shared::format(fmt, std::forward<Args>(args)...));
}

template <typename... Args>
void poe_error(std::string_view fmt, Args&&... args) {
    poe_log(intel::dcap::poe::shared::LogLevel::kError, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
void poe_warn(std::string_view fmt, Args&&... args) {
    poe_log(intel::dcap::poe::shared::LogLevel::kWarn, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
void poe_info(std::string_view fmt, Args&&... args) {
    poe_log(intel::dcap::poe::shared::LogLevel::kInfo, fmt, std::forward<Args>(args)...);
}

template <typename... Args>
void poe_debug(std::string_view fmt, Args&&... args) {
    poe_log(intel::dcap::poe::shared::LogLevel::kDebug, fmt, std::forward<Args>(args)...);
}

template <typename T                               = std::runtime_error,
          intel::dcap::poe::shared::LogLevel Level = intel::dcap::poe::shared::LogLevel::kError, typename... Args>
[[noreturn]] void poe_throw_error(std::string_view fmt, Args&&... args) {
    std::string msg = intel::dcap::poe::shared::format(fmt, std::forward<Args>(args)...);
    poe_log(Level, "{}", msg);
    throw T(msg);
}
