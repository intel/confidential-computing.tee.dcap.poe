/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string>
#include <string_view>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

// SAS POE Tools "genkey" defaults. Kept here so the CLI dispatcher and the
// command implementation share a single source of truth.
inline constexpr std::string_view kGenkeyDefaultSubject  = "POE Test Signer";
inline constexpr std::string_view kGenkeyDefaultOutKey   = "signer.key";
inline constexpr std::string_view kGenkeyDefaultOutChain = "signer.chain.pem";
inline constexpr int              kGenkeyDefaultDays     = 365;

struct GenkeyParams {
    std::string subject;     // leaf CN body (the "[DEBUG] " prefix is added by run_genkey)
    int         days    = 0; // validity in days for both root and leaf; must be positive
    std::string outKey;      // PEM file to write the leaf private key to (mode 0600)
    std::string outChain;    // PEM bundle to write (leaf first, then self-signed root)
    bool        verbose = false;
};

// Generate a 2-element ES384 chain (root self-signed, leaf signed by root) for
// local testing only. The root private key is wiped and discarded; only the
// leaf private key is persisted.
[[nodiscard]] ExitCode run_genkey(const GenkeyParams& params);

}  // namespace intel::dcap::poe::gen
