/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen {

/// `script:` sub-section shared by the `sign` and `verify-devid` sections.
/// `timeoutSeconds` is left unset here so each consumer can apply its own
/// section default (sign: 30, verify-devid: 10).
struct ScriptConfig {
    std::optional<int>       timeoutSeconds;
    std::vector<std::string> passthroughEnv;
};

/// `signer:` section. `kid` defaults to "auto", meaning derive from the
/// resolved x5chain leaf or public key.
struct SignerConfig {
    std::optional<std::string> x5chain;
    std::optional<std::string> pubkey;
    std::optional<std::string> name;
    std::string                kid = "auto";
};

/// `endorsement:` section. `lifetimeDays` and `notAfter` are mutually
/// exclusive; the loader rejects a file that sets both.
struct EndorsementConfig {
    std::optional<std::string> ownerName;
    std::optional<std::string> notBefore;
    std::optional<int>         lifetimeDays;
    std::optional<std::string> notAfter;
    std::optional<std::string> refreshUri;
};

/// `sign:` section.
struct SignConfig {
    std::optional<std::string> signatureProvider;
    ScriptConfig               script;
};

/// `verify-devid:` section.
struct VerifyDeviceIdsConfig {
    std::optional<std::string> trustedDeviceIdProvider;
    std::optional<std::string> pcmTrustAnchor;
    ScriptConfig               script;
};

/// Parsed poe-gen-tool configuration.
struct PoeConfig {
    SignerConfig          signer;
    EndorsementConfig     endorsement;
    SignConfig            sign;
    VerifyDeviceIdsConfig verifyDeviceIds;
};

using ConfigSource = std::variant<std::monostate, std::string, PoeConfig>;

ConfigSource make_config_source(std::optional<std::string> explicit_path);

/// Load and validate a configuration file.
///
/// The file must be a single YAML mapping carrying `config-schema-version: 1`.
/// Unknown top-level sections and unknown keys within known sections are all
/// collected and reported in one pass. Throws std::runtime_error on any schema
/// violation, parse error, or wrong scalar type.
PoeConfig load_poe_config(const std::string& path);

/// Resolve and load configuration. A monostate uses the environment and
/// build-time search order; when no candidate exists, the default PoeConfig is
/// returned. A string is used as an explicit path as-is and never falls back to
/// a default, including an empty string. A PoeConfig is returned as an already-
/// resolved snapshot.
PoeConfig resolve_config(const ConfigSource& config_source);

/// Resolve the configuration file path from the environment and build-time
/// search order: $POE_GEN_TOOL_CONFIG, then the packaged POE_DEFAULT_CONFIG
/// location (or, when that is empty, a path next to the executable). Returns
/// the first candidate that exists, or an empty string when none do.
std::string resolve_config_path();

}  // namespace intel::dcap::poe::gen
