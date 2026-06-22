/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

#include "inc/exit_codes.h"

namespace intel::tools::poe {

/**
 * Parameters for the generate command.
 *
 * Required (must come from config, CLI, or be derivable):
 *   signerName  - may fall back to the CN of `certFile` when provided
 *   owner       - must come from config or --owner
 *   kid         - may be auto-derived from `pubkeyFile` or `certFile`
 *                 (SHA-384 of the SubjectPublicKeyInfo, RFC 9360 §2)
 *
 * Optional:
 *   configFile      - path to poe-gen-tool.yml (default: "./poe-gen-tool.yml")
 *   outFile         - output path for poe.ctx.cbor (default: "poe.ctx.cbor")
 *   issueDate       - ISO date "YYYY-MM-DD[THH:MM:SSZ]" (default: now)
 *   expirationDate  - ISO date (default: issueDate + validityDays from config)
 *   distributionUrl - optional CoRIM distribution URL
 *   pubkeyFile      - signer public key PEM; mutually exclusive with certFile
 *   certFile        - signer X.509 PEM; mutually exclusive with pubkeyFile
 *   certChainFile   - x5chain PEM bundle (leaf->root) embedded in COSE header 33
 *   stripSelfSignedRoot - when true, drop the trailing self-signed root cert
 *                         from the loaded chain before embedding (--strip-root)
 */
struct GenerateParams {
    std::string inputFile;        ///< platform_identifiers.json from extract
    std::string outFile;          ///< output poe.ctx.cbor path
    std::string configFile;       ///< path to poe-gen-tool.yml
    std::string signerName;       ///< overrides config signer_name (CN fallback if empty)
    std::string owner;            ///< overrides config owner
    std::string kid;              ///< overrides config kid (or auto-derived)
    std::string issueDate;        ///< ISO date string (empty = now)
    std::string expirationDate;   ///< ISO date string (empty = now + validityDays)
    std::string distributionUrl;  ///< overrides config distribution_url
    std::string pubkeyFile;       ///< signer pubkey PEM (xor certFile)
    std::string certFile;         ///< signer cert PEM   (xor pubkeyFile)
    std::string certChainFile;    ///< x5chain PEM bundle (leaf first)
    bool        stripSelfSignedRoot = false;  ///< drop trailing self-signed root before embed
    bool        verbose = false;
};

/**
 * Build the unsigned PoE context envelope (poe.ctx.cbor) containing the
 * unsigned CoRIM Platform Ownership Endorsement payload and its associated
 * COSE protected header.
 *
 * Output format (CBOR) — #6.kPoeCtxTag(poe-ctx-map) per CDDL:
 *   poe-ctx-map = {
 *       1 => uint,            ; ctx-syntax-version
 *       2 => tstr,            ; tool-version
 *       3 => bstr,            ; payload (CBOR-encoded #6.501 CoRIM)
 *       4 => bstr,            ; COSE protected header
 *     ? 5 => [+ bstr],        ; x5chain (DER cert chain, leaf first)
 *   }
 *
 * The output file is the pre-signing artifact. Use the `derive-tbs` /
 * `cat-sig` sub-commands (or scripts/assemble_corim.py during development)
 * to derive the TBS, sign it, and assemble the final COSE Sign1 CoRIM.
 *
 * Returns ExitCode::Success on success; Input/Operational/Internal on failure.
 */
[[nodiscard]] ExitCode run_generate(const GenerateParams& params);

}  // namespace intel::tools::poe
