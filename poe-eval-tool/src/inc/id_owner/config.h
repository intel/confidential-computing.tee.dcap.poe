/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "logging.h"
#include "output_emitter.h"

#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

struct IdOwnerConfig {
    int schemaVersion = 0;
    std::optional<std::string> trustAnchor;
    shared::LogLevel verbosity        = shared::LogLevel::kWarn;
    shared::AnsiColourMode ansiColour = shared::AnsiColourMode::kAuto;
};

IdOwnerConfig load_id_owner_config(const std::string& path);

/// Resolve the default configuration file path from the environment and
/// build-time search order: $POE_EVAL_TOOL_CONFIG, then the packaged
/// POE_DEFAULT_CONFIG location (or, when that is empty, a path next to the
/// executable named "poe-eval-tool.cfg"). Returns the first candidate that
/// exists, or an empty string when none do.
std::string resolve_config_path();

}  // namespace intel::dcap::poe::eval
