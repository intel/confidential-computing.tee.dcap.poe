/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <string>
#include <variant>

#include "commands/extract.h"
#include "commands/generate.h"
#include "inc/exit_codes.h"

namespace intel::tools::poe {

enum class Command {
    kNone,
    kExtract,
    kGenerate,
    kDeriveTbs,
    kCatSig,
    kSign,
    kGenkey,
    kVersion,
};

// Allows cxxopts to parse the <command> positional as enum.
inline std::istream& operator>>(std::istream& in, Command& command) {
    std::string token;
    in >> token;

    if (token == "extract") {
        command = Command::kExtract;
    } else if (token == "generate") {
        command = Command::kGenerate;
    } else if (token == "derive-tbs") {
        command = Command::kDeriveTbs;
    } else if (token == "cat-sig") {
        command = Command::kCatSig;
    } else if (token == "sign") {
        command = Command::kSign;
    } else if (token == "genkey") {
        command = Command::kGenkey;
    } else if (token == "version") {
        command = Command::kVersion;
    } else {
        in.setstate(std::ios::failbit);
    }

    return in;
}

struct ParsedOptions {
    InputType   inputType    = InputType::kNone;
    Command     command      = Command::kNone;
    std::string fileName;
    std::string outFile;
    std::string signatureFile;  // cat-sig only: raw 96-byte ECDSA P-384 r||s
    std::string keyFile;        // sign only: PEM EC P-384 private key
    bool        verbFlag         = false;
    bool        includeDeviceIds = false;  // pm + --deviceids opt-in

    // Subcommand-specific options. Only the field corresponding to the
    // selected `command` is meaningful; the others remain default-constructed.
    struct GenerateOptions {
        std::string configFile;
        std::string signerName;
        std::string owner;
        std::string kid;
        std::string issueDate;
        std::string expirationDate;
        std::string distributionUrl;
        // Signer identity sources (mutually exclusive at validation time):
        //   pubkeyFile     -- PEM SubjectPublicKeyInfo; auto-derives kid
        //   certFile       -- PEM X.509 cert; auto-derives kid, CN -> signerName fallback
        // x5chain bundle to embed in the COSE unprotected header (RFC 9360):
        //   certChainFile        -- PEM bundle, leaf first, root last
        //   stripSelfSignedRoot  -- when true, drop the trailing self-signed
        //                           root cert before embedding (--strip-root)
        std::string pubkeyFile;
        std::string certFile;
        std::string certChainFile;
        bool        stripSelfSignedRoot = false;
    } generate;

    struct GenkeyOptions {
        std::string subject;   // leaf CN body (the "[DEBUG] " prefix is added by run_genkey)
        int         days = 0;  // raw parsed value; only meaningful when daysSet is true
        bool        daysSet = false;  // distinguishes "not provided" from an explicit 0
        std::string outKey;
        std::string outChain;
    } genkey;
};

}  // namespace intel::tools::poe

// Defined in POETool.cpp; declared here so test TUs can call it
// without re-including the whole translation unit.
[[nodiscard]] std::variant<intel::tools::poe::ParsedOptions, intel::tools::poe::ExitCode>
parse_arg(int argc, const char* argv[]);
