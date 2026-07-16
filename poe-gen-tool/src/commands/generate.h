/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

struct GenerateParams {
    std::string inputFile;
    std::string outFile;
    std::string configFile;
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
    bool        verbose = false;
};

[[nodiscard]] ExitCode run_generate(const GenerateParams& params);

}  // namespace intel::dcap::poe::gen
