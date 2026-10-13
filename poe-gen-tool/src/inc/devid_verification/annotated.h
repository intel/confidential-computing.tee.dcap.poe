/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "platform_identifiers/platform_identifiers.h"

#include <chrono>
#include <optional>
#include <string>

namespace intel::dcap::poe::gen {

enum class ProvenanceVerificationResult {
    kVerified,
    kRejected,
    kUnverified,
};

enum class CheckOutcome {
    kPass,
    kFail,
    kSkipped,
    kNotApplicable,
};

enum class SourceAuthenticityMechanism {
    kNone,
    kPcmSignature,
};

enum class OwnershipMechanism {
    kNone,
    kFile,
    kScript,
};

enum class RevocationStatus {
    kManual,
    kNotApplicable,
};

struct SourceAuthenticityCheck {
    CheckOutcome outcome;
    SourceAuthenticityMechanism mechanism;
    RevocationStatus revocation;
    std::optional<std::string> signing_cert_chain_pem;
    std::optional<bool> cert_chain_anchor_verified;

    [[nodiscard]] static SourceAuthenticityCheck not_applicable() noexcept {
        return SourceAuthenticityCheck{CheckOutcome::kNotApplicable, SourceAuthenticityMechanism::kNone,
                                       RevocationStatus::kNotApplicable, std::nullopt, std::nullopt};
    }
};

struct OwnershipCheck {
    CheckOutcome outcome;
    OwnershipMechanism mechanism;
};

struct ProvenanceChecks {
    SourceAuthenticityCheck source_authenticity;
    OwnershipCheck ownership;
};

struct ProvenanceVerification {
    ProvenanceVerificationResult result;
    std::chrono::system_clock::time_point verified_at;
    ProvenanceChecks checks;
};

struct AnnotatedPlatformIdentifiers {
    PlatformIdentifiers identifiers;
    ProvenanceVerification provenance_verification;
};

}  // namespace intel::dcap::poe::gen
