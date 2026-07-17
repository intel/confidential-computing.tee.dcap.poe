/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "args/args_parser.h"
#include "exit_code.h"
#include "product_info.h"

#include "logging.h"

#include "id_owner/id_owner.h"
#include "print/print.h"

#include <iostream>
#include <variant>

namespace eval   = intel::dcap::poe::eval;
namespace shared = intel::dcap::poe::shared;

namespace {

[[nodiscard]] eval::ExitCode dispatch_run_id_owner(const eval::IdOwnerArgs& opts, bool cli_verbosity_explicit) {
    return eval::run_id_owner(opts.poe, opts.referenceQuote, opts.poeTrustAnchor, opts.verificationTimestamp,
                              opts.certOut, opts.noChainOut, opts.json, opts.config, opts.noCheckKid,
                              cli_verbosity_explicit);
}

[[nodiscard]] eval::ExitCode dispatch_run_print(const eval::PrintArgs& opts) {
    return eval::run_print(opts.inputFile, opts.type, opts.json);
}

[[nodiscard]] eval::ExitCode dispatch_opts(const eval::ParsedArgs& opts) {
    shared::set_verbosity_level(opts.verbosityLevel);

    switch (opts.command) {
        case eval::Command::kVersion:
            std::cout << eval::PRODUCT_NAME << ' ' << eval::PRODUCT_VERSION << '\n';
            return eval::ExitCode::kSuccess;

        case eval::Command::kIdOwner:
            return dispatch_run_id_owner(opts.idOwner, opts.verbosityLevel > 0);

        case eval::Command::kPrint:
            return dispatch_run_print(opts.print);

        default:
            poe_error("Unsupported command.");
            return eval::ExitCode::kInputFailure;
    }
}

}  // namespace

int main(int argc, const char* argv[]) {
    try {
        const auto parse_result = eval::parse_args(argc, argv);
        if (std::holds_alternative<eval::ExitCode>(parse_result)) {
            return static_cast<int>(std::get<eval::ExitCode>(parse_result));
        }

        return static_cast<int>(dispatch_opts(std::get<eval::ParsedArgs>(parse_result)));
    } catch (const std::exception& e) {
        poe_error("Unexpected exception: {}", e.what());
        return static_cast<int>(eval::ExitCode::kInternalFailure);
    } catch (...) {
        poe_error("Unknown unexpected exception.");
        return static_cast<int>(eval::ExitCode::kInternalFailure);
    }
}
