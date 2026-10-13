/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "devid_verification/file_provider.h"
#include "devid_verification/script_provider.h"
#include "exit_codes.h"
#include "id_types.h"

#include <span>
#include <stdexcept>
#include <string>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen {

using Provider = std::variant<FileProvider, ScriptProvider>;

enum class OwnershipOutcome {
    kPass,
    kFail,
};

struct OwnershipResult {
    OwnershipOutcome outcome;
    std::vector<DeviceId> unvouched_device_ids;
};

class OwnershipError final : public std::runtime_error {
public:
    OwnershipError(ExitCode exit_code, std::string diagnostic);

    [[nodiscard]] ExitCode exit_code() const noexcept { return exit_code_; }

private:
    ExitCode exit_code_;
};

[[nodiscard]] OwnershipResult verify_ownership(const Provider& provider, std::span<const DeviceId> device_ids);

}  // namespace intel::dcap::poe::gen
