/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "args/id_owner_args.h"

#include "args/args_utils.h"
#include "exit_code.h"
#include "logging.h"
#include "product_info.h"

#include <cxxopts.hpp>

namespace intel::dcap::poe::eval {

namespace {

[[nodiscard]] cxxopts::Options create_id_owner_options() {
    cxxopts::Options options{std::string(PRODUCT_NAME), std::string(PRODUCT_DESCRIPTION)};

    options.custom_help("id-owner --poe <file> -r <file> [options]");

    // clang-format off
    options.add_options()
        ("p,poe",             "Path to signed POE CoRIM file", cxxopts::value<std::string>(), "<file>")
        ("r,reference-quote", "Path to TEE Quote file",        cxxopts::value<std::string>(), "<file>")
        ("A,poe-trust-anchor", "Trust material (PEM file, fingerprint, CAdir)",
            cxxopts::value<std::string>(), "<cert|fingerprint|dir>")
        ("T,verification-timestamp", "RFC 3339 timestamp to evaluate against, e.g. 2026-01-01T00:00:00Z",
            cxxopts::value<std::string>(), "<ts>")
        ("o,cert-out", "Write signing certificate chain (PEM) to file", cxxopts::value<std::string>(), "<file>")
        ("no-chain-out", "Suppress signing certificate chain output")
        ("j,json", "Emit single machine-readable JSON object on stdout")
        ("v,verbose", "Raise stderr verbosity (repeatable, e.g. -v or -vv)")
        ("no-check-kid", "Disable verification of key identifier (kid) against signing public key")
        ("config", "Config file path", cxxopts::value<std::string>(), "<file>")
        ("h,help", "Print options help");
    // clang-format on

    return options;
}

}  // namespace

void show_id_owner_usage(std::ostream& os) {
    os << PRODUCT_DESCRIPTION << "\n"
       << "Usage:\n"
       << "  " << PRODUCT_NAME << " id-owner --poe <file> -r <file> [options]\n\n"
       << "Options:\n"
       << "  -p, --poe <file>                 Path to signed POE CoRIM file\n"
       << "  -r, --reference-quote <file>     Path to TEE Quote file\n"
       << "  -A, --poe-trust-anchor <value>   Trust material (PEM file, fingerprint, CAdir)\n"
       << "  -T, --verification-timestamp <ts>  RFC 3339 timestamp to evaluate against,\n"
       << "                                      e.g. 2026-01-01T00:00:00Z\n"
       << "  -o, --cert-out <file>            Write signing certificate chain (PEM) to file\n"
       << "      --no-chain-out               Suppress signing certificate chain output\n"
       << "      --no-check-kid               Disable verification of key identifier (kid) against signing public key\n"
       << "  -j, --json                       Emit single machine-readable JSON object on stdout\n"
       << "  -v, --verbose                    Raise stderr verbosity (repeatable, e.g. -v or -vv)\n"
       << "      --config <file>              Config file path\n"
       << "  -h, --help                       Show this help message\n\n"
       << "Notes:\n"
       << "  --cert-out and --no-chain-out are mutually exclusive.\n"
       << "  --no-chain-out requires a trust anchor to be in effect (via --poe-trust-anchor or the config file).\n";
}

[[nodiscard]] std::variant<ExitCode, IdOwnerArgs> parse_id_owner_args(std::vector<const char*> args) {
    auto id_owner_options = create_id_owner_options();
    IdOwnerArgs opts{};

    cxxopts::ParseResult result;
    try {
        result = id_owner_options.parse(static_cast<int>(args.size()), args.data());
    } catch (const std::exception& e) {
        poe_error("Parsing options failed: {}", e.what());
        show_id_owner_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    if (has_option(result, "help")) {
        show_id_owner_usage();
        return ExitCode::kSuccess;
    }

    if (!has_option(result, "poe")) {
        poe_error("-p/--poe is required.");
        show_id_owner_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    if (!has_option(result, "reference-quote")) {
        poe_error("-r/--reference-quote is required.");
        show_id_owner_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    if (has_option(result, "cert-out") && has_option(result, "no-chain-out")) {
        poe_error("--cert-out and --no-chain-out are mutually exclusive.");
        show_id_owner_usage(std::cerr);
        return ExitCode::kInputFailure;
    }

    // The --no-chain-out precondition (a trust anchor must be in effect) is NOT checked here:
    // a trust anchor can also come from the config file, so CLI-only visibility here isn't enough
    // to decide it. That check is deferred to once the config file has been loaded and merged.

    opts.poe                   = *get_option<std::string>(result, "poe");
    opts.referenceQuote        = *get_option<std::string>(result, "reference-quote");
    opts.poeTrustAnchor        = get_option<std::string>(result, "poe-trust-anchor");
    opts.verificationTimestamp = get_option<std::string>(result, "verification-timestamp");
    opts.certOut               = get_option<std::string>(result, "cert-out");
    opts.noChainOut            = has_option(result, "no-chain-out");
    opts.json                  = has_option(result, "json");
    opts.config                = get_option<std::string>(result, "config");
    opts.noCheckKid            = has_option(result, "no-check-kid");

    return opts;
}

}  // namespace intel::dcap::poe::eval
