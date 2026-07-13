/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_code.h"

#include <optional>
#include <iostream>
#include <string>
#include <variant>
#include <vector>

namespace intel::dcap::poe::eval {

struct PrintArgs {
    std::string inputFile;
    std::optional<std::string> type;
    bool json;
};

void show_print_usage(std::ostream& os = std::cout);
[[nodiscard]] std::variant<ExitCode, PrintArgs> parse_print_args(std::vector<const char*> args);

}  // namespace intel::dcap::poe::eval
