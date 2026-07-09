/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "logging.h"

#include <iostream>

namespace intel::dcap::poe::shared {

namespace {

#ifndef POE_DEFAULT_VERBOSITY
#define POE_DEFAULT_VERBOSITY LogLevel::kNone
#endif

LogLevel g_verbosity_level = POE_DEFAULT_VERBOSITY;

[[nodiscard]] const char* level_name(LogLevel level) {
    switch (level) {
        case LogLevel::kNone:
            return "NONE";
        case LogLevel::kError:
            return "ERROR";
        case LogLevel::kWarn:
            return "WARN";
        case LogLevel::kInfo:
            return "INFO";
        case LogLevel::kDebug:
            return "DEBUG";
    }

    return "LOG";
}

}  // namespace

void set_verbosity_level(LogLevel level) {
    g_verbosity_level = level;
}

void set_verbosity_level(int verbose_count) {
    if (verbose_count <= 0) {
        set_verbosity_level(LogLevel::kWarn);
        return;
    }

    if (verbose_count == 1) {
        set_verbosity_level(LogLevel::kInfo);
        return;
    }

    set_verbosity_level(LogLevel::kDebug);
}

void log_message(LogLevel level, const std::string& message) {
    if (g_verbosity_level == LogLevel::kNone || level == LogLevel::kNone) {
        return;
    }

    if (static_cast<int>(g_verbosity_level) < static_cast<int>(level)) {
        return;
    }

    std::cerr << "[" << level_name(level) << "]: " << message << '\n';
}

}  // namespace intel::dcap::poe::shared
