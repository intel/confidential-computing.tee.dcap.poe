/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/ownership_verifier.h"
#include "devid_verification/file_provider.h"
#include "devid_verification/script_provider.h"

#include <stdexcept>
#include <utility>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen {

OwnershipError::OwnershipError(ExitCode exit_code, std::string diagnostic)
    : std::runtime_error(std::move(diagnostic)), exit_code_(exit_code) {}

OwnershipResult verify_ownership(const Provider& provider, std::span<const DeviceId> device_ids) {
    if (!std::holds_alternative<FileProvider>(provider) && !std::holds_alternative<ScriptProvider>(provider)) {
        throw OwnershipError{ExitCode::Internal, "invalid trusted device-ID provider state"};
    }

    std::vector<bool> memberships;
    if (auto* script_provider = std::get_if<ScriptProvider>(&provider)) {
        try {
            memberships = script_provider->verify(device_ids);
        } catch (const ScriptProviderError& e) {
            throw OwnershipError{e.exit_code(), e.what()};
        }
    } else if (auto* file_provider = std::get_if<FileProvider>(&provider)) {
        try {
            memberships = file_provider->verify(device_ids);
        } catch (const FileProviderError& e) {
            throw OwnershipError{e.exit_code(), e.what()};
        }
    } else {
        throw OwnershipError{ExitCode::Internal, "Invalid provider"};
    }

    if (memberships.size() != device_ids.size()) {
        throw OwnershipError{ExitCode::Internal, "Invalid returned membership size"};
    }

    std::vector<DeviceId> unvouched_device_ids;
    unvouched_device_ids.reserve(device_ids.size());
    for (std::size_t index = 0; index < device_ids.size(); ++index) {
        if (!memberships[index]) {
            unvouched_device_ids.push_back(device_ids[index]);
        }
    }

    return OwnershipResult{
        unvouched_device_ids.empty() ? OwnershipOutcome::kPass : OwnershipOutcome::kFail,
        std::move(unvouched_device_ids),
    };
}

}  // namespace intel::dcap::poe::gen
