/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

struct CatSigParams {
    std::string inputFile;       // poe.ctx.cbor from 'generate'
    std::string signatureFile;   // ECDSA P-384 signature: raw 96-byte r||s
                                 // (DER-encoded signatures are rejected)
    std::string x5chainFile;     // optional signer cert chain PEM (leaf first);
                                 // required when the ctx x5chain is deferred,
                                 // otherwise overrides the embedded chain
    std::string outFile;         // empty => "<inputFile>.signed.corim"
    bool        verbose = false;
};

// Assemble the untagged COSE_Sign1 from ctx envelope + external signature.
// Verifies the signature with the leaf cert (x5chain[0]) BEFORE writing.
[[nodiscard]] ExitCode run_cat_sig(const CatSigParams& params);

}  // namespace intel::dcap::poe::gen
