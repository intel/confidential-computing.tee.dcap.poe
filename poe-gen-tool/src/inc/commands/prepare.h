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
 * Parameters for the `prepare` meta-command.
 *
 * `prepare` is a convenience orchestration of the default external-signing
 * flow. It chains, in-process:
 *
 *     extract  ->  optional device-ID verification  ->  generate  ->  derive-tbs
 *
 * producing both the unsigned ctx envelope (poe.ctx.cbor) and the COSE
 * Sig_Structure to be signed externally (poe.tbs.cbor). It deliberately
 * stops at the process boundary: the operator signs poe.tbs.cbor with their
 * external signer and finishes with `cat-sig`.
 *
 * The fields mirror the union of the `extract` and `generate` parameters plus
 * the optional trusted device-ID provider gate; no artefact-construction logic
 * lives here -- each stage is delegated to the existing `run_extract` /
 * `run_generate` / `run_derive_tbs` entry points.
 */
struct PrepareParams {
    // -- extract stage ----------------------------------------------------
    std::string inputFile;                  ///< PM / PCK cert / Quote
    InputType   type             = InputType::kNone;  ///< kNone => autodetect
    bool        includeDeviceIds = false;   ///< PM-only --deviceids opt-in

    // -- generate stage ---------------------------------------------------
    std::optional<std::string> configFile;  ///< path to poe-gen-tool.cfg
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

    // -- optional device-ID verification gate ----------------------------
    std::optional<std::string> trustedDevidProvider;
    std::optional<int>         trustedDevidProviderTimeout;

    // -- output paths -----------------------------------------------------
    std::string outCtxFile;                 ///< default: poe.ctx.cbor
    std::string outTbsFile;                 ///< default: poe.tbs.cbor

    bool        verbose = false;
};

/**
 * Run the `prepare` meta-command: extract -> optional verification -> generate
 * -> derive-tbs.
 *
 * On success both `outCtxFile` and `outTbsFile` are written and Success is
 * returned. If any stage fails, its exit-code class is surfaced unchanged and
 * the remaining stages are skipped (so a failure before derive-tbs leaves no
 * stale TBS file from this run). The intermediate platform-identifiers JSON is
 * held in a private temporary directory that is removed before returning; a
 * cleanup failure upgrades a Success result to Operational, but never masks an
 * earlier stage failure.
 */
[[nodiscard]] ExitCode run_prepare(const PrepareParams& params);

}  // namespace intel::dcap::poe::gen
