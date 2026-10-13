/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <optional>
#include <string>

#include "config/poe_config.h"
#include "exit_codes.h"

namespace intel::dcap::poe::gen {

enum class VerifyDevidInputType {
    kAuto,  // --type omitted; autodetect the input shape
    kIdentifiers,
    kPcm,
};

// Allows cxxopts to parse the verify-devid --type parameter as an enum.
inline std::istream& operator>>(std::istream& in, VerifyDevidInputType& type) {
    std::string token;
    in >> token;

    if (token == "identifiers") {
        type = VerifyDevidInputType::kIdentifiers;
    } else if (token == "pcm") {
        type = VerifyDevidInputType::kPcm;
    } else {
        in.setstate(std::ios::failbit);
    }

    return in;
}

struct VerifyDevidParams {
    std::string inputFile;
    VerifyDevidInputType type = VerifyDevidInputType::kAuto;
    ConfigSource config;
    std::optional<std::string> trustedDevidProvider;
    std::optional<int> trustedDevidProviderTimeout;
    std::optional<std::string> pcmTrustAnchor;
    std::optional<std::string> outFile;
    bool verbose = false;
};

[[nodiscard]] ExitCode run_verify_devid(const VerifyDevidParams& params);

}  // namespace intel::dcap::poe::gen
