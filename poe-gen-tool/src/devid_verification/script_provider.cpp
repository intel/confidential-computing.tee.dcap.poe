/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/script_provider.h"

#include "../execution_sandbox/execution_sandbox.h"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace intel::dcap::poe::gen {
namespace {

constexpr int EXIT_CODE_INCOMPLETE = 3;
constexpr int EXIT_CODE_COMPLETE = 0;

// The script protocol requires canonical uppercase tokens, unlike DeviceId::parse.
[[nodiscard]] bool is_canonical_device_id(std::string_view token) noexcept {
    if (token.size() != 32) return false;

    return std::all_of(token.begin(), token.end(), [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
    });
}

[[noreturn]] void throw_protocol_error(std::string_view detail) {
    throw ScriptProviderError(ExitCode::Operational,
                              "script provider returned invalid membership output: " + std::string(detail));
}

[[nodiscard]] std::unordered_set<std::string_view> parse_memberships(std::string_view output) {
    std::unordered_set<std::string_view> memberships;

    if (output.empty()) return memberships;

    if (output.back() == '\n') {
        output.remove_suffix(1);
        if (!output.empty() && output.back() == '\r') output.remove_suffix(1);
    }

    if (output.empty()) return memberships;

    std::size_t token_start = 0;
    while (true) {
        const std::size_t comma = output.find(',', token_start);

        const std::string_view token = output.substr(
            token_start, comma == std::string_view::npos ? std::string_view::npos : comma - token_start);
        if (token.empty()) throw_protocol_error("membership output contains an empty deviceId");

        memberships.emplace(token);

        if (comma == std::string_view::npos) break;
        token_start = comma + 1;
    }

    return memberships;
}

void validate_memberships(const std::unordered_set<std::string_view>& memberships,
                          std::span<const DeviceId> device_ids) {
    std::unordered_set<std::string_view> requested_ids;
    requested_ids.reserve(device_ids.size());
    for (const auto& device_id : device_ids) requested_ids.emplace(device_id.text());

    for (const auto& membership : memberships) {
        if (!is_canonical_device_id(membership)) {
            throw_protocol_error("token is not 32 uppercase hexadecimal characters");
        }

        if (!requested_ids.contains(membership)) {
            throw_protocol_error("returned an ID that was not requested");
        }
    }
}

}  // namespace

ScriptProviderError::ScriptProviderError(ExitCode exit_code, std::string diagnostic)
    : std::runtime_error(std::move(diagnostic)), exit_code_(exit_code) {}

std::vector<bool> ScriptProvider::verify(std::span<const DeviceId> device_ids) const {
    if (timeout <= std::chrono::seconds::zero()) {
        throw ScriptProviderError(ExitCode::Input, "script provider timeout must be positive");
    }

    std::vector<std::string> passthrough = passthroughEnv;
    passthrough.emplace_back("HOME");
    passthrough.emplace_back("PATH");

    if (!executablePath.is_absolute()) {
        throw ScriptProviderError(ExitCode::Input,
                                  "script provider executable path must be absolute: " + executablePath.string());
    }

    std::string request;
    for (std::size_t index = 0; index < device_ids.size(); ++index) {
        if (index != 0) request.push_back(',');
        request.append(device_ids[index].text());
    }
    request.push_back('\n');

    std::cerr << "[WARN] Using external device-ID provider script: " << executablePath.string() << '\n';

    CompletedProcess process;
    try {
        process = run_sandboxed_process(executablePath, std::move(request), timeout, std::move(passthrough));
    } catch (const SandboxError& error) {
        throw ScriptProviderError(ExitCode::Operational,
                                  "script provider '" + executablePath.string() + "' execution failed: " +
                                      error.what());
    }

    if (process.exit_code != EXIT_CODE_COMPLETE && process.exit_code != EXIT_CODE_INCOMPLETE) {
        throw ScriptProviderError(ExitCode::Operational,
                                  "script provider '" + executablePath.string() +
                                      "' returned unsupported exit status " + std::to_string(process.exit_code));
    }

    const auto memberships = parse_memberships(process.standard_output);
    validate_memberships(memberships, device_ids);

    std::vector<bool> result;
    result.reserve(device_ids.size());
    for (const auto& device_id : device_ids) {
        result.push_back(memberships.contains(device_id.text()));
    }

    const bool complete = std::all_of(result.begin(), result.end(), [](bool member) { return member; });
    if ((process.exit_code == EXIT_CODE_COMPLETE && !complete) ||
        (process.exit_code == EXIT_CODE_INCOMPLETE && complete)) {
        std::cerr << "[WARN] Script provider status/membership disagreement: path='"
                  << executablePath.string() << "' status=" << process.exit_code
                  << " membership=" << (complete ? "complete" : "incomplete") << '\n';
    }

    return result;
}

}  // namespace intel::dcap::poe::gen
