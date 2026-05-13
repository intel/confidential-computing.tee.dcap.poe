/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <string>
#include <variant>

#include "commands/extract.h"

namespace intel::tools::poe {

enum class Command {
    kNone,
    kExtract,
    kVersion,
};

// Allows cxxopts to parse the <command> positional as enum.
inline std::istream& operator>>(std::istream& in, Command& command) {
    std::string token;
    in >> token;

    if (token == "extract") {
        command = Command::kExtract;
    } else if (token == "version") {
        command = Command::kVersion;
    } else {
        in.setstate(std::ios::failbit);
    }

    return in;
}

struct ParsedOptions {
    InputType inputType = InputType::kNone;
    Command command = Command::kNone;
    std::string fileName;
    std::string outFile;
    bool verbFlag    = false;
    bool noDeviceIds = false;
};

}  // namespace intel::tools::poe

// Defined in POETool.cpp; declared here so test TUs can call it
// without re-including the whole translation unit.
[[nodiscard]] std::variant<intel::tools::poe::ParsedOptions, int> parse_arg(int argc, const char* argv[]);
