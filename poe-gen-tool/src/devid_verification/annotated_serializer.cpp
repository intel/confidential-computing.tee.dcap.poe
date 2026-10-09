/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/annotated_serializer.h"

#include "platform_identifiers/serializer.h"
#include "rfc3339.h"

#include <nlohmann/json.hpp>

#include <cassert>
#include <optional>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

using OrderedJson = nlohmann::ordered_json;

const char* provenance_verification_result_to_string(ProvenanceVerificationResult result) {
    switch (result) {
        case ProvenanceVerificationResult::kVerified:
            return "verified";
        case ProvenanceVerificationResult::kRejected:
            return "rejected";
        case ProvenanceVerificationResult::kUnverified:
            return "unverified";
    }

    assert(false && "Invalid ProvenanceVerificationResult enum value");
    return "unknown";
}

const char* check_outcome_to_string(CheckOutcome outcome) {
    switch (outcome) {
        case CheckOutcome::kPass:
            return "pass";
        case CheckOutcome::kFail:
            return "fail";
        case CheckOutcome::kSkipped:
            return "skipped";
        case CheckOutcome::kNotApplicable:
            return "not-applicable";
    }

    assert(false && "Invalid CheckOutcome enum value");
    return "unknown";
}

const char* source_authenticity_mechanism_to_string(SourceAuthenticityMechanism mechanism) {
    switch (mechanism) {
        case SourceAuthenticityMechanism::kNone:
            return "none";
        case SourceAuthenticityMechanism::kPcmSignature:
            return "pcm-signature";
    }

    assert(false && "Invalid SourceAuthenticityMechanism enum value");
    return "unknown";
}

const char* ownership_mechanism_to_string(OwnershipMechanism mechanism) {
    switch (mechanism) {
        case OwnershipMechanism::kNone:
            return "none";
        case OwnershipMechanism::kFile:
            return "file";
        case OwnershipMechanism::kScript:
            return "script";
    }

    assert(false && "Invalid OwnershipMechanism enum value");
    return "unknown";
}

const char* revocation_status_to_string(RevocationStatus status) {
    switch (status) {
        case RevocationStatus::kManual:
            return "manual";
        case RevocationStatus::kNotApplicable:
            return "not-applicable";
    }

    assert(false && "Invalid RevocationStatus enum value");
    return "unknown";
}

}  // namespace

std::vector<std::byte>
serialize_annotated_platform_identifiers(const AnnotatedPlatformIdentifiers& annotated_platform_identifiers) {
    const auto& provenance = annotated_platform_identifiers.provenance_verification;

    const auto& source_authenticity_check = provenance.checks.source_authenticity;

    // clang-format off
    OrderedJson source_authenticity = {
        {"outcome", check_outcome_to_string(source_authenticity_check.outcome)},
        {"mechanism", source_authenticity_mechanism_to_string(source_authenticity_check.mechanism)},
        {"revocation", revocation_status_to_string(source_authenticity_check.revocation)}
    };
    // clang-format on

    if (source_authenticity_check.cert_chain_anchor_verified.has_value()) {
        source_authenticity.emplace("certChainAnchorVerified", *source_authenticity_check.cert_chain_anchor_verified);
    }
    if (source_authenticity_check.signing_cert_chain_pem.has_value()) {
        source_authenticity.emplace("signingCertChainPem", *source_authenticity_check.signing_cert_chain_pem);
    }

    // clang-format off
    OrderedJson extra_fields = {
        {"deviceIdProvenanceVerification", {
            {"result", provenance_verification_result_to_string(provenance.result)},
            {"verifiedAt", shared::format_rfc3339(provenance.verified_at)},
            {"checks", {
                {"sourceAuthenticity", std::move(source_authenticity)},
                {"ownership", {
                    {"outcome", check_outcome_to_string(provenance.checks.ownership.outcome)},
                    {"mechanism", ownership_mechanism_to_string(provenance.checks.ownership.mechanism)}
                }}
            }}
        }}
    };
    // clang-format on

    for (const auto& item : annotated_platform_identifiers.identifiers.extra_fields().items()) {
        extra_fields.emplace(item.key(), OrderedJson(item.value()));
    }

    std::optional<std::vector<DeviceId>> device_ids;
    if (const auto identifiers_device_ids = annotated_platform_identifiers.identifiers.device_ids();
        identifiers_device_ids.has_value()) {
        device_ids.emplace(identifiers_device_ids->begin(), identifiers_device_ids->end());
    }

    auto identifiers = make_platform_identifiers(annotated_platform_identifiers.identifiers.piid(),
                                                 std::move(device_ids), std::move(extra_fields));
    return serialize_platform_identifiers(identifiers);
}

}  // namespace intel::dcap::poe::gen
