/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_code.h"
#include "args/id_owner_args.h"
#include "args/print_args.h"

#include <cassert>
#include <istream>
#include <string>
#include <variant>

namespace intel::dcap::poe::eval {

enum class Command {
    kIdOwner,
    kPrint,
    kVersion,
};

constexpr const char* command_string(Command command) {
    switch (command) {
        case Command::kIdOwner:
            return "id-owner";
        case Command::kPrint:
            return "print";
        case Command::kVersion:
            return "version";
    }

    assert(false && "Invalid Command enum value");
    return "unknown";
}

inline std::istream& operator>>(std::istream& in, Command& command) {
    std::string token;
    in >> token;

    if (token == command_string(Command::kIdOwner)) {
        command = Command::kIdOwner;
        return in;
    }

    if (token == command_string(Command::kPrint)) {
        command = Command::kPrint;
        return in;
    }

    if (token == command_string(Command::kVersion)) {
        command = Command::kVersion;
        return in;
    }

    in.setstate(std::ios::failbit);
    return in;
}

struct ParsedArgs {
    Command command    = Command::kVersion;
    int verbosityLevel = 0;

    IdOwnerArgs idOwner;
    PrintArgs print;
};

[[nodiscard]] std::variant<ExitCode, ParsedArgs> parse_args(int argc, const char* argv[]);

}  // namespace intel::dcap::poe::eval
