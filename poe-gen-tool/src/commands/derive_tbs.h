/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

namespace intel::tools::poe {

struct DeriveTbsParams {
    std::string inputFile;   // poe.ctx.cbor from 'generate'
    std::string outFile;     // empty => "<inputFile>.tbs"
    bool        verbose = false;
};

// Read ctx envelope and write TBS bytes (default outFile: <inputFile>.tbs).
// Returns 0 on success, non-zero on error.
[[nodiscard]] int run_derive_tbs(const DeriveTbsParams& params);

}  // namespace intel::tools::poe
