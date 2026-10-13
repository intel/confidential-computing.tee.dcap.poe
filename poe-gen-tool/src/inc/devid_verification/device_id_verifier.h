/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "devid_verification/annotated.h"
#include "devid_verification/ownership_verifier.h"
#include "exit_codes.h"
#include "devid_verification/pcm_parser.h"

#include <chrono>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

/// Owned verification settings for one command invocation.
struct VerificationOptions {
    std::optional<Provider> provider;
    std::optional<std::string> pcmTrustAnchor;
};

/// A failure for which no verification result can be produced.
class VerificationError final : public std::runtime_error {
public:
    VerificationError(ExitCode exit_code, std::string diagnostic);

    [[nodiscard]] ExitCode exit_code() const noexcept { return exit_code_; }

private:
    ExitCode exit_code_;
};

/// Verification-derived state for constructing an annotated identifiers result.
class VerificationResult final {
public:
    VerificationResult(const VerificationResult&)            = default;
    VerificationResult(VerificationResult&&)                 = default;
    VerificationResult& operator=(const VerificationResult&) = default;
    VerificationResult& operator=(VerificationResult&&)      = default;

    /// Complete value for `deviceIdProvenanceVerification`.
    [[nodiscard]] const ProvenanceVerification& provenance_verification() const noexcept {
        return provenance_verification_;
    }

    /// Device IDs not vouched for by a successfully completed provider operation.
    /// The IDs retain mapping order and are non-empty for a rejected result.
    /// They support policy diagnostics and are not part of the annotated output.
    [[nodiscard]] std::span<const DeviceId> unvouched_device_ids() const noexcept { return unvouched_device_ids_; }

private:
    VerificationResult(ProvenanceVerificationResult result, std::chrono::system_clock::time_point verified_at,
                       ProvenanceChecks checks, std::vector<DeviceId> unvouched_device_ids);

    ProvenanceVerification provenance_verification_;
    std::vector<DeviceId> unvouched_device_ids_;

    friend VerificationResult verify_device_ids(const VerificationOptions& options,
                                                const PlatformIdentifiers& identifiers);
    friend VerificationResult verify_device_ids(const VerificationOptions& options, const ParsedPcm& pcm);
};

/// Verify an already-parsed identifiers document.
///
/// @throws VerificationError when an input, operational, or internal failure
///         prevents verification from completing.
[[nodiscard]] VerificationResult verify_device_ids(const VerificationOptions& options,
                                                   const PlatformIdentifiers& identifiers);

/// Authenticate an already-parsed PCM and verify its device IDs when a provider
/// is selected.
///
/// A PCM without a provider can complete as unverified after source
/// authentication succeeds. PCM authentication failure prevents completion.
///
/// @throws VerificationError when an input, operational, or internal failure
///         prevents verification from completing.
[[nodiscard]] VerificationResult verify_device_ids(const VerificationOptions& options, const ParsedPcm& pcm);

}  // namespace intel::dcap::poe::gen
