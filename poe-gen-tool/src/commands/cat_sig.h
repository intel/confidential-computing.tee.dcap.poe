/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

namespace intel::tools::poe {

struct CatSigParams {
    std::string inputFile;       // poe.ctx.cbor from 'generate'
    std::string signatureFile;   // ECDSA P-384 signature: raw 96-byte r||s
                                 // or ASN.1 DER `Ecdsa-Sig-Value` (auto-detected)
    std::string outFile;         // empty => "<inputFile>.signed.corim"
    bool        verbose = false;
};

// Assemble the untagged COSE_Sign1 from ctx envelope + external signature.
// Verifies the signature with the leaf cert (x5chain[0]) BEFORE writing.
// Returns 0 on success, non-zero on error.
[[nodiscard]] int run_cat_sig(const CatSigParams& params);

}  // namespace intel::tools::poe
