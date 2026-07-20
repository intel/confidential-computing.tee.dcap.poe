/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_code.h"
#include "intel_dcap_poe.hpp"
#include "output_emitter.h"

#include <chrono>
#include <nlohmann/json.hpp>
#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

using ColorScheme = shared::ColorScheme;

void emit_failure_json(ToolStatus status, const std::string& msg,
                       const std::optional<nlohmann::json>& extra_fields = std::nullopt);

void emit_failure_human_readable(ToolStatus status, const std::string& msg,
                                 const std::optional<nlohmann::json>& extra_fields = std::nullopt);

void emit_json(const PoeOutput& output, std::chrono::system_clock::time_point verification_timestamp,
               bool cert_chain_anchored, bool no_chain_out);

void emit_human_readable(const PoeOutput& output, std::chrono::system_clock::time_point verification_timestamp,
                         bool cert_chain_anchored, bool no_chain_out, const ColorScheme& colors);

// Emits a failure in the requested format and returns the ExitCode that corresponds to `status`,
// so callers can simply `return emit_failure(...);` instead of an if/else + separate return.
[[nodiscard]] ExitCode emit_failure(bool is_json, ToolStatus status, const std::string& msg,
                                    const std::optional<nlohmann::json>& extra_fields = std::nullopt);

// Mirrors emit_failure() for the success path.
[[nodiscard]] ExitCode emit_success(bool is_json, const PoeOutput& output,
                                    std::chrono::system_clock::time_point verification_timestamp,
                                    bool cert_chain_anchored, bool no_chain_out, const ColorScheme& colors);

}  // namespace intel::dcap::poe::eval
