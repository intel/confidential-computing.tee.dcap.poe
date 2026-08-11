/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/print.h"

#include "print/corim_emitter.h"
#include "print/input_type.h"
#include "print/quote_emitter.h"
#include "quote_parser/quote_parser.h"

#include "poe_corim_parser.h"
#include "exit_code.h"
#include "file_utils.h"
#include "logging.h"
#include "args/print_args.h"

#include <cassert>
#include <cstddef>
#include <span>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

[[nodiscard]] ExitCode run_print(const std::string& input_file, const std::optional<std::string>& type, bool json) {
    std::vector<std::byte> file_bytes;
    try {
        file_bytes = shared::read_file(input_file, shared::NO_FILE_SIZE_LIMIT, /*not_empty=*/true);
    } catch (const std::exception& file_ex) {
        poe_error("Reading file '{}' failed: {}", input_file, file_ex.what());
        return ExitCode::kInputFailure;
    }

    std::optional<InputType> parsed_type;
    if (type.has_value()) {
        parsed_type = input_type_from_str(*type);
        if (!parsed_type.has_value()) {
            poe_error("Invalid --type value: {}", *type);
            return ExitCode::kInputFailure;
        }
    }

    auto resolved_type = detect_input_type(file_bytes);

    if (resolved_type.has_value() && parsed_type.has_value() && *parsed_type != *resolved_type) {
        poe_error("--type mismatch: requested '{}' but autodetected '{}'", input_type_to_str(*parsed_type),
                  input_type_to_str(*resolved_type));
        return ExitCode::kInputFailure;
    }

    if (!resolved_type.has_value() && !parsed_type.has_value()) {
        poe_error("Failed to detect input type");
        show_print_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    if (parsed_type.has_value()) {
        resolved_type = *parsed_type;
    }

    switch (*resolved_type) {
        case InputType::kQuote: {
            try {
                auto quote = shared::parse_quote(file_bytes);
                if (json) {
                    emit_quote_json(quote);
                } else {
                    emit_quote_human_readable(quote);
                }
                return ExitCode::kSuccess;
            } catch (const std::exception& e) {
                poe_error("Failed to parse quote: {}", e.what());
                show_print_usage(std::cerr);
                return ExitCode::kInputFailure;
            }
        }

        case InputType::kCorim: {
            eval_lib::CorimData corim_data;
            eval_lib::CorimParser corim_parser;

            PoeStatus parse_status =
                corim_parser.parse(std::span<const std::byte>(file_bytes.data(), file_bytes.size()), corim_data);

            if (parse_status != PoeStatus::OK) {
                poe_error("Failed to parse CoRIM");
                show_print_usage(std::cerr);
                return ExitCode::kInputFailure;
            }

            try {
                if (json) {
                    emit_corim_json(corim_data);
                } else {
                    emit_corim_human_readable(corim_data);
                }
            } catch (const std::exception& e) {
                poe_error("Failed to parse CoRIM: {}", e.what());
                show_print_usage(std::cerr);
                return ExitCode::kInputFailure;
            }

            return ExitCode::kSuccess;
        }
    }

    assert(false && "Invalid InputType enum value");
    return ExitCode::kInternalFailure;
}

}  // namespace intel::dcap::poe::eval
