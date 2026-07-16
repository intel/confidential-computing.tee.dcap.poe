/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <gtest/gtest.h>

#include <iostream>
#include <sstream>
#include <string>
#include <variant>
#include <vector>

#include "cli_types.h"

// RAII guard that restores std::cout and std::cerr rdbufs on scope exit,
// ensuring restoration even if an exception is thrown.
struct StreamRestoreGuard {
    std::streambuf* savedCout;
    std::streambuf* savedCerr;
    StreamRestoreGuard(std::streambuf* c, std::streambuf* e) : savedCout(c), savedCerr(e) {}
    ~StreamRestoreGuard() {
        std::cout.rdbuf(savedCout);
        std::cerr.rdbuf(savedCerr);
    }
    StreamRestoreGuard(const StreamRestoreGuard&) = delete;
    StreamRestoreGuard& operator=(const StreamRestoreGuard&) = delete;
};

// Run parse_arg() while suppressing any stdout/stderr output (usage messages,
// error strings) so that GTest output stays clean.
// parse_arg is defined in POETool.cpp, compiled into the test binary via
// POEToolUT.cpp which includes that TU. This declaration (from cli_types.h)
// lets all other test TUs call it without re-including POETool.cpp.
inline std::variant<intel::dcap::poe::gen::ParsedOptions, intel::dcap::poe::gen::ExitCode>
runParse(std::initializer_list<const char*> args)
{
    std::vector<const char*> argv(args);
    std::ostringstream sink;
    StreamRestoreGuard guard(std::cout.rdbuf(sink.rdbuf()), std::cerr.rdbuf(sink.rdbuf()));
    return parse_arg(static_cast<int>(argv.size()), argv.data());
}
