/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "args/args_parser.h"

#include "args/args_utils.h"
#include "exit_code.h"
#include "args/id_owner_args.h"
#include "logging.h"
#include "args/print_args.h"
#include "product_info.h"

#include <cxxopts.hpp>

#include <iostream>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

cxxopts::Options create_root_options() {
    cxxopts::Options options{std::string(PRODUCT_NAME), std::string(PRODUCT_DESCRIPTION)};

    options.custom_help("[--verbose] <command> [<args>]");

    // clang-format off
    options.add_options()
        ("v,verbose", "Raise stderr verbosity (repeatable)")
        ("h,help", "Show command help")
        ("command", "Subcommand to run: id-owner | print | version",
         cxxopts::value<Command>());
    // clang-format on

    options.parse_positional({"command"});
    options.positional_help("");
    options.allow_unrecognised_options();
    return options;
}

void show_root_usage(std::ostream& os = std::cout) {
    os << PRODUCT_DESCRIPTION << "\n"
       << "Usage:\n"
       << "  " << PRODUCT_NAME << " [--verbose] <command> [<args>]\n\n"
       << "Commands:\n"
       << "  id-owner   Verify a Platform Ownership Endorsement against a TEE Quote\n"
       << "  print      Pretty-print CoRIM or TEE Quote structures\n"
       << "  version    Show tool version\n\n"
       << "Global options:\n"
       << "  -v, --verbose  Raise stderr verbosity (repeatable)\n"
       << "  -h, --help     Show this help message\n\n";
}

[[nodiscard]] std::vector<const char*> create_subcommand_argv(Command command,
                                                              const std::vector<std::string>& unmatched) {
    std::vector<const char*> sub_argv;
    sub_argv.reserve(unmatched.size() + 1);

    sub_argv.push_back(command_string(command));
    for (const auto& arg : unmatched) {
        sub_argv.push_back(arg.c_str());
    }

    return sub_argv;
}

}  // namespace

[[nodiscard]] std::variant<ExitCode, ParsedArgs> parse_args(int argc, const char* argv[]) {
    auto root_options = create_root_options();
    ParsedArgs out{};

    if (argc == 1) {
        show_root_usage();
        return ExitCode::kSuccess;
    }

    cxxopts::ParseResult result;
    try {
        result = root_options.parse(argc, argv);
    } catch (const std::exception& e) {
        poe_error("Parsing options failed: {}", e.what());
        show_root_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    bool subcommand_help = false;

    if (has_option(result, "help")) {
        if (!has_option(result, "command")) {
            show_root_usage();
            return ExitCode::kSuccess;
        }

        subcommand_help = true;
    }

    if (!has_option(result, "command")) {
        show_root_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    out.verbosityLevel = static_cast<int>(result.count("verbose"));
    out.command        = *get_option<Command>(result, "command");

    auto rest = result.unmatched();
    if (subcommand_help) rest.insert(rest.begin(), "--help");

    auto sub_argv = create_subcommand_argv(out.command, rest);

    switch (out.command) {
        case Command::kVersion:
            if (sub_argv.size() != 1) {
                poe_error("'version' does not take additional arguments.");
                show_root_usage(std::cerr);
                return ExitCode::kInputFailure;
            }

            break;

        case Command::kIdOwner: {
            const auto sub_res = parse_id_owner_args(sub_argv);
            if (std::holds_alternative<ExitCode>(sub_res)) {
                return std::get<ExitCode>(sub_res);
            }
            out.idOwner = std::get<IdOwnerArgs>(sub_res);
            break;
        }

        case Command::kPrint: {
            const auto sub_res = parse_print_args(sub_argv);
            if (std::holds_alternative<ExitCode>(sub_res)) {
                return std::get<ExitCode>(sub_res);
            }
            out.print = std::get<PrintArgs>(sub_res);
            break;
        }

        default:
            poe_error("Unknown command.");
            show_root_usage(std::cerr);
            return ExitCode::kInputFailure;
    }

    return out;
}

}  // namespace intel::dcap::poe::eval
