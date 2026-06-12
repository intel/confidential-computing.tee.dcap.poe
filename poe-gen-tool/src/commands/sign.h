/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

namespace intel::tools::poe {

struct SignParams {
    std::string inputFile;   // poe.ctx.cbor from 'generate'
    std::string keyFile;     // PEM EC P-384 private key (unencrypted)
    std::string outFile;     // empty => "<inputFile>.signed.corim"
    bool        verbose = false;
};

// Sign the ctx envelope in-process and write the final COSE_Sign1 CoRIM.
// The key MUST match the public key in x5chain[0] (verified before signing).
// Returns 0 on success, non-zero on error.
[[nodiscard]] int run_sign(const SignParams& params);

}  // namespace intel::tools::poe
