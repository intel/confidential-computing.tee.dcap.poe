/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <optional>
#include <string>

#include "commands/extract.h"  // InputType
#include "exit_codes.h"

namespace intel::dcap::poe::gen {

/**
 * Parameters for the `issue` meta-command.
 *
 * `issue` is a convenience orchestration of the in-process signing flow. It
 * chains, in-process:
 *
 *     extract  ->  generate  ->  sign
 *
 * producing the final signed COSE_Sign1 CoRIM (poe.signed.corim) in a single
 * invocation. For the external-signer flow, use the `derive-tbs` + `cat-sig`
 * pair after `generate`; `issue` instead signs locally with the supplied PEM
 * key.
 *
 * The fields mirror the union of the `extract`, `generate`, and `sign`
 * parameters; no artefact-construction logic lives here -- each stage is
 * delegated to the existing `run_extract` / `run_generate` / `run_sign`
 * entry points.
 */
struct IssueParams {
    // -- extract stage ----------------------------------------------------
    std::string inputFile;                  ///< PM / PCK cert / Quote
    InputType   type             = InputType::kNone;  ///< kNone => autodetect
    bool        includeDeviceIds = false;   ///< PM-only --deviceids opt-in

    // -- generate stage ---------------------------------------------------
    std::optional<std::string> configFile;  ///< path to poe-gen-tool.yml
    std::string signerName;                 ///< overrides config signer_name
    std::string ownerName;                  ///< overrides config owner
    std::string kid;                        ///< overrides config / auto-derive
    std::string notBefore;                  ///< endorsement start (empty = now)
    std::string notAfter;                   ///< endorsement end (XOR lifetime)
    int         lifetimeDays = 0;           ///< endorsement lifetime in days
    bool        lifetimeDaysSet = false;    ///< distinguishes 0 from "unset"
    std::string refreshUri;                 ///< protected-header refresh URI
    std::string x5chainFile;                ///< x5chain PEM bundle (leaf first)
    std::string pubkeyFile;                 ///< signer pubkey PEM (XOR x5chain)
    bool        stripSelfSignedRoot       = false;  ///< drop trailing root cert
    bool        noCheckKid                = false;  ///< skip --kid cross-check
    bool        allowValidityExceedsChain = true;   ///< WARN vs refuse

    // -- sign stage -------------------------------------------------------
    std::string keyFile;                    ///< PEM EC P-384 private key

    // -- output path ------------------------------------------------------
    std::string outFile;                    ///< default: poe.signed.corim

    bool        verbose = false;
};

/**
 * Run the `issue` meta-command: extract -> generate -> sign.
 *
 * On success `outFile` holds the signed COSE_Sign1 CoRIM and Success is
 * returned. If any stage fails, its exit-code class is surfaced unchanged and
 * the remaining stages are skipped (so a failure before sign leaves no stale
 * signed CoRIM from this run). The intermediate platform-identifiers JSON and
 * unsigned ctx envelope are held in private temporary files that are always
 * removed before returning.
 */
[[nodiscard]] ExitCode run_issue(const IssueParams& params);

}  // namespace intel::dcap::poe::gen
