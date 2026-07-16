/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

struct SignParams {
    std::string inputFile;   // poe.ctx.cbor from 'generate'
    std::string keyFile;     // PEM EC P-384 private key (unencrypted)
    std::string x5chainFile; // optional signer cert chain PEM (leaf first);
                             // required when the ctx x5chain is deferred,
                             // otherwise overrides the embedded chain
    std::string outFile;     // empty => "<inputFile>.signed.corim"
    bool        verbose = false;
};

// Sign the ctx envelope in-process and write the final COSE_Sign1 CoRIM.
// The key MUST match the public key in x5chain[0] (verified before signing).
[[nodiscard]] ExitCode run_sign(const SignParams& params);

}  // namespace intel::dcap::poe::gen
