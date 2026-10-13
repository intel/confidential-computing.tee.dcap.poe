/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/verify_devid.h"

#include "atomic_file.h"
#include "config/poe_config.h"
#include "config/verification_options.h"
#include "constants.h"
#include "devid_verification/annotated_serializer.h"
#include "devid_verification/device_id_verifier.h"
#include "devid_verification/pcm_parser.h"
#include "error_io.h"
#include "file_utils.h"
#include "platform_identifiers/parser.h"
#include "utils.h"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

enum class InputShape {
    kUnknown,
    kIdentifiers,
    kPcm,
};

[[nodiscard]] bool trust_verification_warnings_suppressed() noexcept {
    const char* env_value = std::getenv("POE_NO_TRUST_VERIFICATION_WARNINGS");
    return env_value != nullptr && std::string_view{env_value} == "1";
}

void emit_pcm_trust_limitation_warnings(bool trust_anchor_supplied) {
    if (trust_verification_warnings_suppressed()) return;

    std::cerr
        << "[WARN] PCM validated without checking certificate revocation status; use the standalone X.509 toolset for "
           "complete trust verification"
        << '\n';
    if (!trust_anchor_supplied)
        std::cerr << "[WARN] PCM signing chain not anchored - supply --pcm-trust-anchor or anchor externally" << '\n';
}

[[nodiscard]] InputShape classify_input_shape(std::span<const std::byte> input) {
    try {
        const auto document = nlohmann::ordered_json::parse(shared::bytes_as_string(input));
        if (!document.is_object()) return InputShape::kUnknown;

        const bool has_pcm_marker         = document.contains("platformComposition");
        const bool has_identifiers_marker = document.contains("syntaxVersion") ||
                                            document.contains("platformInstanceId") || document.contains("deviceIds");

        if (has_pcm_marker && has_identifiers_marker) return InputShape::kUnknown;

        if (has_pcm_marker) return InputShape::kPcm;
        if (has_identifiers_marker) return InputShape::kIdentifiers;
    } catch (const nlohmann::json::exception&) {
    }

    return InputShape::kUnknown;
}

ExitCode publish_output(const std::optional<std::string>& out_file, const std::vector<std::byte>& bytes) {
    try {
        if (out_file.has_value()) {
            std::vector<uint8_t> atomic_bytes;
            atomic_bytes.reserve(bytes.size());
            for (const auto byte : bytes)
                atomic_bytes.push_back(std::to_integer<uint8_t>(byte));
            atomic_write_file(*out_file, atomic_bytes);
            return ExitCode::Success;
        }

        std::cout << shared::bytes_as_string(bytes);
        std::cout.flush();
        if (!std::cout) return report_error("Failed to write verification output to stdout", ExitCode::Operational);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Operational);
    }
    return ExitCode::Success;
}

}  // namespace

ExitCode run_verify_devid(const VerifyDevidParams& params) {
    PoeConfig config;
    try {
        config = resolve_config(params.config);
    } catch (const std::exception& error) {
        return report_error("Failed to load config: " + std::string{error.what()}, ExitCode::Input);
    }

    VerificationCliOverrides overrides = {
        .provider       = params.trustedDevidProvider,
        .timeoutSeconds = params.trustedDevidProviderTimeout,
        .pcmTrustAnchor = params.pcmTrustAnchor,
    };

    VerificationOptions options;
    try {
        options = resolve_verification_options(config.verifyDeviceIds, overrides);
    } catch (const std::invalid_argument& error) {
        return report_error("Invalid verify-devid options: " + std::string{error.what()}, ExitCode::Input);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    std::vector<std::byte> input_bytes;
    try {
        input_bytes = shared::read_file<std::vector<std::byte>>(params.inputFile, constants::kMaxIdentifiersJsonBytes,
                                                                /*not_empty=*/true);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Input);
    }

    bool is_pcm = false;
    try {
        switch (params.type) {
            case VerifyDevidInputType::kPcm:
                is_pcm = true;
                break;
            case VerifyDevidInputType::kIdentifiers:
                is_pcm = false;
                break;
            case VerifyDevidInputType::kAuto:
                switch (classify_input_shape(input_bytes)) {
                    case InputShape::kPcm:
                        is_pcm = true;
                        break;
                    case InputShape::kIdentifiers:
                        is_pcm = false;
                        break;
                    case InputShape::kUnknown:
                        return report_error("unable to classify input as PCM or identifiers", ExitCode::Input);
                }
                break;
        }
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    std::optional<PlatformIdentifiers> identifiers;
    std::optional<ParsedPcm> pcm;
    try {
        if (is_pcm) {
            pcm.emplace(parse_pcm(input_bytes));
        } else {
            identifiers.emplace(parse_identifiers(input_bytes));
        }
    } catch (const PcmParseError& error) {
        return report_error(error.what(), ExitCode::Input);
    } catch (const IdentifiersParseError& error) {
        return report_error(error.what(), ExitCode::Input);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    if (!is_pcm && options.pcmTrustAnchor.has_value()) {
        std::cerr << "[WARN] PCM trust anchor is ignored for identifiers input\n";
    }

    std::optional<VerificationResult> verification;
    try {
        if (is_pcm) {
            verification.emplace(verify_device_ids(options, *pcm));
        } else {
            verification.emplace(verify_device_ids(options, *identifiers));
        }
    } catch (const VerificationError& error) {
        return report_error(error.what(), error.exit_code());
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    ExitCode completed_exit;
    switch (verification->provenance_verification().result) {
        case ProvenanceVerificationResult::kVerified:
            completed_exit = ExitCode::Success;
            break;
        case ProvenanceVerificationResult::kRejected:
            completed_exit = ExitCode::Policy;
            for (const auto& device_id : verification->unvouched_device_ids()) {
                std::cerr << "[ERROR] Device ID not vouched for: " << device_id << '\n';
            }
            break;
        case ProvenanceVerificationResult::kUnverified:
            if (!is_pcm) {
                return report_error("identifiers verification completed without an ownership result",
                                    ExitCode::Internal);
            }
            completed_exit = ExitCode::Success;
            break;
        default:
            return report_error("invalid completed device-ID verification result", ExitCode::Internal);
    }

    if (is_pcm) emit_pcm_trust_limitation_warnings(options.pcmTrustAnchor.has_value());

    std::vector<std::byte> output;
    try {
        PlatformIdentifiers output_identifiers = [&]() {
            if (is_pcm) {
                return make_platform_identifiers(std::move(pcm->piid), std::move(pcm->device_ids),
                                                 nlohmann::ordered_json::object());
            }
            return std::move(*identifiers);
        }();
        AnnotatedPlatformIdentifiers annotated{std::move(output_identifiers), verification->provenance_verification()};
        output = serialize_annotated_platform_identifiers(annotated);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    const auto output_exit = publish_output(params.outFile, output);
    if (output_exit != ExitCode::Success) return output_exit;
    return completed_exit;
}

}  // namespace intel::dcap::poe::gen
