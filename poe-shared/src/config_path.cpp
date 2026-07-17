/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config_path.h"

#include <cstdlib>
#include <filesystem>
#include <string>
#include <system_error>

namespace intel::dcap::poe::shared {

namespace {

namespace fs = std::filesystem;

}  // namespace

std::string resolve_config_path(const std::string& env_var, const std::string& packaged_default,
                                const std::string& default_filename) {
    std::error_code ec;

    if (const char* env = std::getenv(env_var.c_str()); env && *env) {
        // We use the two-parameter variant of fs::exists to prevent filesystem exceptions
        if (fs::exists(env, ec)) return env;
        ec.clear();
    }

    if (!packaged_default.empty()) {
        if (fs::exists(packaged_default, ec)) return packaged_default;
        return std::string{};
    }

    const fs::path exe = fs::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        const fs::path candidate = exe.parent_path() / default_filename;
        if (fs::exists(candidate, ec)) return candidate.string();
    }
    return std::string{};
}

}  // namespace intel::dcap::poe::shared
