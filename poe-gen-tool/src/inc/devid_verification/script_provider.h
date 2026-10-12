/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_codes.h"
#include "id_types.h"

#include <chrono>
#include <filesystem>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

class ScriptProviderError final : public std::runtime_error {
public:
    ScriptProviderError(ExitCode exit_code, std::string diagnostic);

    [[nodiscard]] ExitCode exit_code() const noexcept { return exit_code_; }

private:
    ExitCode exit_code_;
};

/// Script-backed provider settings after configuration and CLI precedence are
/// resolved. Provider execution is deliberately deferred.
struct ScriptProvider {
    std::filesystem::path executablePath;
    std::chrono::seconds timeout;
    std::vector<std::string> passthroughEnv;

    [[nodiscard]] std::vector<bool> verify(std::span<const DeviceId> device_ids) const;
};

}  // namespace intel::dcap::poe::gen
