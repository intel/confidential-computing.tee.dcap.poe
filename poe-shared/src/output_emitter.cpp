/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "output_emitter.h"

#include <iostream>
#include <string>
#include <optional>
#include <nlohmann/json.hpp>

namespace intel::dcap::poe::shared {

ColorScheme::ColorScheme(AnsiColourMode mode, bool is_err_tty) {
    if (mode == AnsiColourMode::kAlways || (mode == AnsiColourMode::kAuto && is_err_tty)) {
        green  = "\033[32m";
        red    = "\033[31m";
        yellow = "\033[33m";
        cyan   = "\033[36m";
        bold   = "\033[1m";
        reset  = "\033[0m";
    }
}

namespace {

std::string format_value(const nlohmann::ordered_json& val) {
    if (val.is_string()) {
        return val.get<std::string>();
    }

    if (val.is_boolean()) {
        return val.get<bool>() ? "true" : "false";
    }

    if (val.is_number()) {
        return val.dump();
    }

    if (val.is_null()) {
        return "null";
    }

    return val.dump();
}

void pretty_print_object(std::ostream& out, const nlohmann::ordered_json& object, int indent_level) {
    std::string indent(static_cast<std::size_t>(indent_level), ' ');

    if (object.is_object()) {
        for (auto it = object.begin(); it != object.end(); ++it) {
            std::string key = it.key();
            const auto& val = it.value();

            if (val.is_object()) {
                out << indent << key << ":\n";
                pretty_print_object(out, val, indent_level + 2);
                continue;
            }

            if (val.is_array()) {
                out << indent << key << ":\n";
                pretty_print_object(out, val, indent_level + 2);
                continue;
            }

            std::string val_str = format_value(val);
            if (val_str.find('\n') != std::string::npos) {
                out << indent << key << ":\n" << val_str;
                if (!val_str.empty() && val_str.back() != '\n') {
                    out << "\n";
                }
                continue;
            }

            int prefix_len = indent_level + static_cast<int>(key.length()) + 1;
            int pad_len    = 25 - prefix_len;
            if (pad_len > 0) {
                out << indent << key << ":" << std::string(static_cast<size_t>(pad_len), ' ') << val_str << "\n";
                continue;
            }

            out << indent << key << ": " << val_str << "\n";
        }

        return;
    }

    if (object.is_array()) {
        for (const auto& item : object) {
            if (item.is_object() || item.is_array()) {
                out << indent << "-\n";
                pretty_print_object(out, item, indent_level + 2);
                continue;
            }

            out << indent << "- " << format_value(item) << "\n";
        }

        return;
    }

    out << indent << format_value(object) << "\n";
}

}  // namespace

void emit_output_json(const nlohmann::ordered_json& data, std::ostream& out) {
    out << data.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
}

void emit_output_human_readable(const std::string& header, const nlohmann::ordered_json& data,
                                const std::optional<ColorScheme>& /*colors*/, std::ostream& out) {
    // TODO: Currently coloured output not supported
    if (!header.empty()) {
        out << header << ":\n";
    }
    pretty_print_object(out, data, 2);
}

}  // namespace intel::dcap::poe::shared
