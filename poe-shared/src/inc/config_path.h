/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

namespace intel::dcap::poe::shared {

/**
 * Resolve a tool's default configuration file path using the common search
 * order shared by poe-gen-tool and poe-eval-tool:
 *
 *   1. $env_var, if set and the file it names exists.
 *   2. packaged_default, if non-empty and the file it names exists - this is
 *      the compile-time constant the build bakes in.
 *   3. When packaged_default is empty, a file named default_filename next to the
 *      running executable, resolved via /proc/self/exe, if it exists.
 *
 * Returns the first candidate that exists, or an empty string if none do.
 * Absence at every location is not an error - callers should treat "" as
 * "no default config; run entirely off CLI flags and derived defaults."
 */
[[nodiscard]] std::string resolve_config_path(const std::string& env_var, const std::string& packaged_default,
                                              const std::string& default_filename);

}  // namespace intel::dcap::poe::shared
