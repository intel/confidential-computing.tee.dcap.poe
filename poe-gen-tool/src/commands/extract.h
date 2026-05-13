/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <string>

namespace intel::tools::poe {

enum class InputType {
    kNone,
    kPM,
    kPckCert,
    kQuote,
};

// Allows cxxopts to parse the --type parameter as enum.
std::istream& operator>>(std::istream& in, InputType& type);

// Execute the extract command. Returns process exit code.
// outFile: write JSON output to this path instead of stdout (empty = stdout).
// noDeviceIds: omit the "deviceIds" array (pm type only).
int run_extract(InputType type, const std::string& fileName, bool verbose,
                const std::string& outFile, bool noDeviceIds);

}  // namespace intel::tools::poe
