/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/device_id_verifier.h"
#include "devid_verification/ownership_verifier.h"
#include "devid_verification/source_authenticity_verifier.h"
#include "format.h"

#include <chrono>
#include <exception>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

[[noreturn]] void throw_input(std::string_view diagnostic) {
    throw VerificationError{ExitCode::Input, std::string{diagnostic}};
}

[[noreturn]] void throw_internal(std::string_view diagnostic) {
    throw VerificationError{ExitCode::Internal, std::string{diagnostic}};
}

struct OwnershipVerificationCompletion {
    ProvenanceVerificationResult result;
    OwnershipCheck ownershipCheck;
    std::vector<DeviceId> unvouchedDeviceIds;
};

[[nodiscard]] OwnershipVerificationCompletion complete_ownership_verification(const Provider& provider,
                                                                              std::span<const DeviceId> device_ids) {
    auto ownership = verify_ownership(provider, device_ids);

    ProvenanceVerificationResult result;
    switch (ownership.outcome) {
        case OwnershipOutcome::kPass:
            result = ProvenanceVerificationResult::kVerified;
            break;
        case OwnershipOutcome::kFail:
            result = ProvenanceVerificationResult::kRejected;
            break;
        default:
            throw_internal("invalid completed ownership outcome");
    }

    CheckOutcome check_outcome;
    switch (ownership.outcome) {
        case OwnershipOutcome::kPass:
            check_outcome = CheckOutcome::kPass;
            break;
        case OwnershipOutcome::kFail:
            check_outcome = CheckOutcome::kFail;
            break;
        default:
            throw_internal("invalid completed ownership outcome");
    }

    OwnershipMechanism ownership_mechanism;
    if (std::holds_alternative<FileProvider>(provider)) {
        ownership_mechanism = OwnershipMechanism::kFile;
    } else if (std::holds_alternative<ScriptProvider>(provider)) {
        ownership_mechanism = OwnershipMechanism::kScript;
    } else {
        throw_internal("invalid trusted device-ID provider state");
    }

    OwnershipCheck ownership_check{check_outcome, ownership_mechanism};
    return OwnershipVerificationCompletion{
        result,
        std::move(ownership_check),
        std::move(ownership.unvouched_device_ids),
    };
}

}  // namespace

VerificationError::VerificationError(ExitCode exit_code, std::string diagnostic)
    : std::runtime_error(std::move(diagnostic)), exit_code_(exit_code) {}

VerificationResult::VerificationResult(ProvenanceVerificationResult result,
                                       std::chrono::system_clock::time_point verified_at, ProvenanceChecks checks,
                                       std::vector<DeviceId> unvouched_device_ids)
    : provenance_verification_{result, verified_at, std::move(checks)},
      unvouched_device_ids_{std::move(unvouched_device_ids)} {
}

VerificationResult verify_device_ids(const VerificationOptions& options, const PlatformIdentifiers& identifiers) {
    try {
        const auto device_ids = identifiers.device_ids();
        if (!device_ids.has_value() || device_ids->empty())
            throw_input("device-ID mapping is required for verification");
        if (!options.provider.has_value())
            throw_input("a trusted device-ID provider is required for identifiers verification");

        const auto verified_at = std::chrono::system_clock::now();
        auto ownership         = complete_ownership_verification(*options.provider, *device_ids);

        ProvenanceChecks checks{SourceAuthenticityCheck::not_applicable(), std::move(ownership.ownershipCheck)};

        return VerificationResult{ownership.result, verified_at, std::move(checks),
                                  std::move(ownership.unvouchedDeviceIds)};
    } catch (const VerificationError&) {
        throw;
    } catch (const OwnershipError& error) {
        throw VerificationError{error.exit_code(), error.what()};
    } catch (const std::exception& e) {
        throw_internal(shared::format("unexpected device-ID verification failure: {}", e.what()));
    }
}

VerificationResult verify_device_ids(const VerificationOptions& options, const ParsedPcm& pcm) {
    try {
        if (pcm.device_ids.empty()) throw_input("device-ID mapping is required for verification");

        const auto verified_at = std::chrono::system_clock::now();

        auto authenticity_result = authenticate_pcm_source(pcm, options.pcmTrustAnchor, verified_at);
        auto authenticity_check = SourceAuthenticityCheck{
            CheckOutcome::kPass,
            SourceAuthenticityMechanism::kPcmSignature,
            RevocationStatus::kManual,
            std::move(authenticity_result.signing_cert_chain_pem),
            authenticity_result.cert_chain_anchor_verified,
        };

        if (!options.provider.has_value()) {
            ProvenanceChecks checks{
                std::move(authenticity_check),
                OwnershipCheck{CheckOutcome::kSkipped, OwnershipMechanism::kNone},
            };
            return VerificationResult{ProvenanceVerificationResult::kUnverified, verified_at, std::move(checks), {}};
        }

        auto ownership = complete_ownership_verification(*options.provider, pcm.device_ids);
        ProvenanceChecks checks{std::move(authenticity_check), std::move(ownership.ownershipCheck)};
        return VerificationResult{ownership.result, verified_at, std::move(checks),
                                  std::move(ownership.unvouchedDeviceIds)};
    } catch (const VerificationError&) {
        throw;
    } catch (const SourceAuthenticityError& error) {
        throw VerificationError{error.exit_code(), error.what()};
    } catch (const OwnershipError& error) {
        throw VerificationError{error.exit_code(), error.what()};
    } catch (const std::exception& e) {
        throw_internal(shared::format("unexpected device-ID verification failure: {}", e.what()));
    }
}

}  // namespace intel::dcap::poe::gen
