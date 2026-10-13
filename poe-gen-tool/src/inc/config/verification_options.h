/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "config/poe_config.h"
#include "devid_verification/device_id_verifier.h"

#include <optional>
#include <string>

namespace intel::dcap::poe::gen {

/// Raw command-line values that override the selected configuration.
struct VerificationCliOverrides {
    std::optional<std::string> provider;
    std::optional<int> timeoutSeconds;
    std::optional<std::string> pcmTrustAnchor;
};

/// Interpret and validate a loaded verification configuration, then merge it
/// with CLI values.
///
/// Configured provider syntax and all verification-specific semantic rules are
/// validated before any CLI value is considered. CLI syntax and semantics are
/// then validated, CLI-over-config precedence is applied, and an owned
/// effective value is returned.
VerificationOptions resolve_verification_options(const VerifyDeviceIdsConfig& config,
                                                 const VerificationCliOverrides& overrides);

}  // namespace intel::dcap::poe::gen
