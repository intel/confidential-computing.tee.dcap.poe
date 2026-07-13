/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/print.h"

#include "exit_code.h"

#include <cxxopts.hpp>

#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

[[nodiscard]] ExitCode run_print(const std::string& /*input_file*/, const std::optional<std::string>& /*type*/,
                                 bool /*json*/) {
    // TODO
    return ExitCode::kInternalFailure;
}

}  // namespace intel::dcap::poe::eval
