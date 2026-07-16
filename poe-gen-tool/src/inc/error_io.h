/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_codes.h"

#include <iostream>
#include <string_view>

namespace intel::dcap::poe::gen {

// Convenience helper for the repeated "[ERROR]: <msg>\n; return <code>" pattern
// used by command-mode entry points. Prints msg to std::cerr with the standard
// "[ERROR]: " prefix and returns the supplied exit code so callers can write
// `return report_error(e.what(), ExitCode::Input);`.
[[nodiscard]] inline ExitCode report_error(std::string_view msg, ExitCode code) {
    std::cerr << "[ERROR]: " << msg << '\n';
    return code;
}

}  // namespace intel::dcap::poe::gen
