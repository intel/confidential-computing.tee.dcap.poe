/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <optional>
#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

enum class InputType {
    kNone,
    kPM,
    kPckCert,
    kQuote,
};

// Allows cxxopts to parse the --type parameter as enum.
std::istream& operator>>(std::istream& in, InputType& type);

// Auto-detect the source kind from a file's leading bytes. Returns nullopt
// when the file is unreadable or matches none of: PEM PCK certificate,
// Base16-encoded Platform Manifest, raw SGX/TDX Quote.
std::optional<InputType> detect_input_type(const std::string& fileName);

// Execute the extract command.
// outFile: write JSON output to this path instead of stdout (empty = stdout).
// includeDeviceIds: PM-only opt-in; no-op elsewhere.
[[nodiscard]] ExitCode run_extract(InputType type, const std::string& fileName,
                                   bool verbose, const std::string& outFile,
                                   bool includeDeviceIds);

}  // namespace intel::dcap::poe::gen
