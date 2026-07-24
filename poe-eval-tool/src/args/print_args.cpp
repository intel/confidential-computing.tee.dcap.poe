/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "args/print_args.h"

#include "args/args_utils.h"
#include "exit_code.h"
#include "logging.h"
#include "product_info.h"

#include <cxxopts.hpp>

#include <string>

namespace intel::dcap::poe::eval {

namespace {

[[nodiscard]] cxxopts::Options create_print_options() {
    cxxopts::Options options{std::string(PRODUCT_NAME), std::string(PRODUCT_DESCRIPTION)};

    options.custom_help("print <input_file> [options]");

    // clang-format off
    options.add_options()
        ("t,type", "Override type autodetection (poe | quote)", cxxopts::value<std::string>(), "<poe|quote>")
        ("j,json", "Emit a single well-formed JSON object on stdout")
        ("input-file", "Path to input file", cxxopts::value<std::string>())
        ("h,help", "Print options help");
    // clang-format on

    options.parse_positional({"input-file"});
    options.positional_help("");
    return options;
}

}  // namespace

void show_print_usage(std::ostream& os) {
    os << PRODUCT_DESCRIPTION << "\n"
       << "Usage:\n"
       << "  " << PRODUCT_NAME << " print <input_file> [options]\n\n"
       << "Options:\n"
       << "  -t, --type <poe|quote>  Override type autodetection (poe | quote)\n"
       << "  -j, --json              Emit a single well-formed JSON object on stdout\n"
       << "  -h, --help              Show this help message\n\n";
}

[[nodiscard]] std::variant<ExitCode, PrintArgs> parse_print_args(std::vector<const char*> args) {
    auto print_options = create_print_options();
    PrintArgs opts{};

    cxxopts::ParseResult result;
    try {
        result = print_options.parse(static_cast<int>(args.size()), args.data());
    } catch (const std::exception& e) {
        poe_error("Parsing options failed: {}", e.what());
        show_print_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    if (has_option(result, "help")) {
        show_print_usage();
        return ExitCode::kSuccess;
    }

    if (!has_option(result, "input-file")) {
        poe_error("Missing input file.");
        show_print_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    opts.inputFile = *get_option<std::string>(result, "input-file");
    opts.type      = get_option<std::string>(result, "type");
    opts.json      = has_option(result, "json");

    return opts;
}

}  // namespace intel::dcap::poe::eval
