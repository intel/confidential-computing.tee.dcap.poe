/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_config.h"

#include "constants.h"

#include <yaml-cpp/yaml.h>

#include <filesystem>
#include <stdexcept>
#include <string>

namespace intel::tools::poe {

PoeConfig load_poe_config(const std::string& path) {
    PoeConfig cfg;

    if (!std::filesystem::exists(path)) {
        return cfg;  // defaults
    }

    YAML::Node doc;
    try {
        doc = YAML::LoadFile(path);
    } catch (const YAML::Exception& e) {
        throw std::runtime_error(std::string("Failed to parse config '") + path + "': " + e.what());
    }

    if (!doc.IsMap()) {
        throw std::runtime_error("Config file '" + path + "' must be a YAML mapping");
    }

    // Field reads can also throw YAML::TypedBadConversion (a YAML::Exception
    // subclass) when a value has the wrong scalar type, e.g.
    //   validity_days: "abc"   or   signer_name: 42 (when read as string in
    //   strict-string contexts). Wrap them so callers only see the documented
    //   std::runtime_error contract.
    try {
        if (doc["signer_name"])      cfg.signerName   = doc["signer_name"].as<std::string>();
        if (doc["owner"])            cfg.owner        = doc["owner"].as<std::string>();
        if (doc["validity_days"])    cfg.validityDays = doc["validity_days"].as<int>();
        if (doc["kid"])              cfg.kid          = doc["kid"].as<std::string>();
        if (doc["distribution_url"]) cfg.distributionUrl = doc["distribution_url"].as<std::string>();
        if (doc["pubkey_file"])      cfg.pubkeyFile      = doc["pubkey_file"].as<std::string>();
        if (doc["cert_file"])        cfg.certFile        = doc["cert_file"].as<std::string>();
        if (doc["cert_chain_file"])  cfg.certChainFile   = doc["cert_chain_file"].as<std::string>();
    } catch (const YAML::Exception& e) {
        throw std::runtime_error(
            std::string("Invalid field type in config '") + path + "': " + e.what());
    }

    // Always range-check: the in-struct default is pinned to
    // constants::kDefaultValidityDays and a static_assert in constants.h
    // guarantees the default itself is in range, so this check can never
    // reject a default invocation.
    if (cfg.validityDays <= 0 || cfg.validityDays > constants::kMaxValidityDays) {
        throw std::runtime_error(
            "validity_days in '" + path + "' must be in (0, " +
            std::to_string(constants::kMaxValidityDays) + "]; got " +
            std::to_string(cfg.validityDays));
    }

    return cfg;
}

}  // namespace intel::tools::poe
