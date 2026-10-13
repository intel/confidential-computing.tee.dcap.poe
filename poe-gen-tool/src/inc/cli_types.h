/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <optional>
#include <string>
#include <variant>

#include "commands/extract.h"
#include "commands/generate.h"
#include "commands/print.h"
#include "commands/verify_devid.h"
#include "exit_codes.h"

namespace intel::dcap::poe::gen {

enum class Command {
    kNone,
    kExtract,
    kGenerate,
    kDeriveTbs,
    kCatSig,
    kSign,
    kGenkey,
    kPrepare,
    kPrint,
    kIssue,
    kVerifyDevid,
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
    } else if (token == "prepare") {
        command = Command::kPrepare;
    } else if (token == "print") {
        command = Command::kPrint;
    } else if (token == "issue") {
        command = Command::kIssue;
    } else if (token == "verify-devid") {
        command = Command::kVerifyDevid;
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
    std::string x5chainFile;    // cat-sig / sign: optional signer cert chain PEM
    bool        verbFlag         = false;
    bool        includeDeviceIds = false;  // pm + --deviceids opt-in

    // Subcommand-specific options. Only the field corresponding to the
    // selected `command` is meaningful; the others remain default-constructed.
    struct GenerateOptions {
        std::optional<std::string> configFile;
        std::string signerName;
        std::string ownerName;
        std::string kid;
        std::string notBefore;
        std::string notAfter;
        int         lifetimeDays = 0;
        bool        lifetimeDaysSet = false;
        std::string refreshUri;
        std::string x5chainFile;
        std::string pubkeyFile;
        bool        stripSelfSignedRoot       = false;
        bool        noCheckKid                = false;
        bool        allowValidityExceedsChain = true;
    } generate;

    struct GenkeyOptions {
        std::string subject;   // leaf CN body (the "[DEBUG] " prefix is added by run_genkey)
        int         days = 0;  // raw parsed value; only meaningful when daysSet is true
        bool        daysSet = false;  // distinguishes "not provided" from an explicit 0
        std::string outKey;
        std::string outChain;
    } genkey;

    struct PrepareOptions {
        std::optional<std::string> trustedDevidProvider;
        std::optional<int>         trustedDevidProviderTimeout;
        std::string outCtxFile;  // default: poe.ctx.cbor
        std::string outTbsFile;  // default: poe.tbs.cbor
    } prepare;

    struct PrintOptions {
        PrintArtifactType type = PrintArtifactType::kAuto;  // --type override
        bool              json = false;                     // --json flag
    } print;

    struct VerifyDevidOptions {
        VerifyDevidInputType type = VerifyDevidInputType::kAuto;
        std::optional<std::string> configFile;
        std::optional<std::string> trustedDevidProvider;
        std::optional<int> trustedDevidProviderTimeout;
        std::optional<std::string> pcmTrustAnchor;
        std::optional<std::string> outFile;
    } verifyDevid;
};

}  // namespace intel::dcap::poe::gen

// Defined in main.cpp; declared here so test TUs can call it
// without re-including the whole translation unit.
[[nodiscard]] std::variant<intel::dcap::poe::gen::ParsedOptions, intel::dcap::poe::gen::ExitCode>
parse_arg(int argc, const char* argv[]);
