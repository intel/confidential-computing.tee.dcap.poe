/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

/// Reports failures to execute a process.
class SandboxError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

struct CompletedProcess {
    std::string standard_output;
    int exit_code;
};

/// Runs the resolved executable with a strictly positive timeout. On success,
/// returns its bounded stdout and normal exit code; execution failures throw
/// SandboxError. `passthrough_env` lists parent environment variable names to
/// copy into the child in list order: empty names and names containing NUL or
/// `=` are rejected, unset names are skipped, and duplicates keep their first
/// occurrence. All unlisted parent variables are absent from the child.
[[nodiscard]] CompletedProcess run_sandboxed_process(const std::filesystem::path& resolved_executable,
                                                     std::string stdin_data, std::chrono::seconds timeout,
                                                     std::vector<std::string> passthrough_env);

}  // namespace intel::dcap::poe::gen
