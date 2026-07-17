/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>
#include <optional>
#include <iostream>

#include <nlohmann/json.hpp>

namespace intel::dcap::poe::shared {

enum class AnsiColourMode { kAuto, kAlways, kNever };

struct ColorScheme {
    const char* green  = "";
    const char* red    = "";
    const char* yellow = "";
    const char* cyan   = "";
    const char* bold   = "";
    const char* reset  = "";

    ColorScheme(AnsiColourMode mode, bool is_err_tty);
};

void emit_output_json(const nlohmann::ordered_json& data, std::ostream& out = std::cout);

void emit_output_human_readable(const std::string& header, const nlohmann::ordered_json& data,
                                const std::optional<ColorScheme>& colors = std::nullopt, std::ostream& out = std::cout);

}  // namespace intel::dcap::poe::shared
