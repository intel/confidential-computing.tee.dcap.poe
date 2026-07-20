/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/output.h"
#include "output_emitter.h"
#include "format.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <iostream>
#include <string>

namespace intel::dcap::poe::eval {

void emit_json(const PoeOutput& output, std::chrono::system_clock::time_point verification_timestamp,
               bool cert_chain_anchored, bool no_chain_out) {
    // clang-format off
    nlohmann::ordered_json verification_output = {
        {"status", "ok"},
        {"ownerName", output.ownerName},
        {"signerName", output.signerName},
        {"platformInstanceId", output.platformInstanceId},
        {"endorsementNotBefore", shared::format_utc_timestamp(output.endorsementNotBefore)},
        {"endorsementNotAfter", shared::format_utc_timestamp(output.endorsementNotAfter)},
        {"effectiveNotBefore", shared::format_utc_timestamp(output.effectiveNotBefore)},
        {"effectiveNotAfter", shared::format_utc_timestamp(output.effectiveNotAfter)},
        {"verificationTimestamp", shared::format_utc_timestamp(verification_timestamp)},
        {"certChainAnchorVerified", cert_chain_anchored},
    };
    // clang-format on

    if (output.refreshUri.has_value()) {
        verification_output["refreshUri"] = *output.refreshUri;
    }

    if (!no_chain_out) {
        verification_output["signingCertChainPem"] = output.signingCertChainPem;
    }

    shared::emit_output_json(verification_output);
}

void emit_human_readable(const PoeOutput& output, std::chrono::system_clock::time_point verification_timestamp,
                         bool cert_chain_anchored, bool no_chain_out, const ColorScheme& /*colors*/) {
    // clang-format off
    nlohmann::ordered_json verification_output = {
        {"PIID", output.platformInstanceId},
        {"Platform Owner", output.ownerName},
        {"CoRIM Signer", output.signerName},
        {"Endorsement Validity", {
            {"Issued at", shared::format_utc_timestamp(output.endorsementNotBefore)},
            {"Expires at", shared::format_utc_timestamp(output.endorsementNotAfter)},
        }},
        {"Effective Validity", {
            {"Not before", shared::format_utc_timestamp(output.effectiveNotBefore)},
            {"Not after", shared::format_utc_timestamp(output.effectiveNotAfter)},
            {"Anchored", cert_chain_anchored ? "yes" : "no"},
            {"Evaluated at", shared::format_utc_timestamp(verification_timestamp)},
        }},
    };
    // clang-format on

    if (output.refreshUri.has_value()) {
        verification_output["Refresh URI"] = *output.refreshUri;
    }

    if (!no_chain_out) {
        verification_output["Signing certificate chain (PEM)"] = output.signingCertChainPem;
    }

    shared::emit_output_human_readable("Platform Ownership Verified", verification_output);
}

void emit_failure_json(ToolStatus status, const std::string& msg, const std::optional<nlohmann::json>& extra_fields) {
    // clang-format off
    nlohmann::ordered_json failure_output = {
        {"status", "error"},
        {"error", status_to_string(status)},
        {"errorCode", static_cast<int>(status)},
        {"errorClass", error_class(status)},
        {"message", msg},
    };
    // clang-format on

    if (extra_fields.has_value() && extra_fields->is_object()) {
        failure_output.update(*extra_fields);
    }

    shared::emit_output_json(failure_output);
}

void emit_failure_human_readable(ToolStatus status, const std::string& msg,
                                 const std::optional<nlohmann::json>& extra_fields) {
    // clang-format off
    nlohmann::ordered_json failure_output = {
        {"Error Code", static_cast<int>(status)},
        {"Error Name", status_to_string(status)},
        {"Error Class", error_class(status)},
        {"Message", msg},
    };
    // clang-format on

    if (extra_fields.has_value() && extra_fields->is_object()) {
        for (const auto& [key, value] : extra_fields->items()) {
            failure_output[key] = value;
        }
    }

    shared::emit_output_human_readable("Platform Ownership Verification Failed", failure_output, std::nullopt,
                                       std::cerr);
}

ExitCode emit_failure(bool is_json, ToolStatus status, const std::string& msg,
                      const std::optional<nlohmann::json>& extra_fields) {
    if (is_json) {
        emit_failure_json(status, msg, extra_fields);
    } else {
        emit_failure_human_readable(status, msg, extra_fields);
    }
    return to_exit_code(status);
}

ExitCode emit_success(bool is_json, const PoeOutput& output,
                      std::chrono::system_clock::time_point verification_timestamp, bool cert_chain_anchored,
                      bool no_chain_out, const ColorScheme& colors) {
    if (is_json) {
        emit_json(output, verification_timestamp, cert_chain_anchored, no_chain_out);
    } else {
        emit_human_readable(output, verification_timestamp, cert_chain_anchored, no_chain_out, colors);
    }
    return ExitCode::kSuccess;
}

}  // namespace intel::dcap::poe::eval
