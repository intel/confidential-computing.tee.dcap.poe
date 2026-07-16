/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

struct DeriveTbsParams {
    std::string inputFile;   // poe.ctx.cbor from 'generate'
    std::string outFile;     // empty => "<inputFile>.tbs"
    bool        verbose = false;
};

// Read ctx envelope and write TBS bytes (default outFile: <inputFile>.tbs).
[[nodiscard]] ExitCode run_derive_tbs(const DeriveTbsParams& params);

}  // namespace intel::dcap::poe::gen
