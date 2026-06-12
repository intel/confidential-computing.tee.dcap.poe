/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <optional>
#include <string>

#include "inc/constants.h"

namespace intel::tools::poe {

/**
 * Configuration loaded from poe-gen-tool.yml.
 *
 * Example YAML:
 *   signer_name: "Intel Corporation"
 *   owner: "My Platform Owner"
 *   validity_days: 365
 *   kid: "my-signing-key-id"
 *   distribution_url: "https://example.com/corim"   # optional
 */
struct PoeConfig {
    std::string signerName;
    std::string owner;
    int         validityDays = constants::kDefaultValidityDays;
    std::string kid;
    std::optional<std::string> distributionUrl;
    // Optional signer identity sources (YAML keys: pubkey_file, cert_file,
    // cert_chain_file). When set, the generate command derives `kid` (and
    // optionally `signerName`) from these files; see GenerateParams.
    std::optional<std::string> pubkeyFile;
    std::optional<std::string> certFile;
    std::optional<std::string> certChainFile;
};

/**
 * Load configuration from a YAML file.
 *
 * If the file does not exist the function returns a default-constructed
 * PoeConfig (all strings empty, validityDays = 365).
 *
 * Throws std::runtime_error on YAML parse errors.
 */
PoeConfig load_poe_config(const std::string& path);

}  // namespace intel::tools::poe
