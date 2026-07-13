/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "exit_code.h"

namespace intel::dcap::poe::eval {

ExitCode from_poe_status(PoeStatus status) noexcept {
    switch (status) {
        case PoeStatus::OK:
            return ExitCode::kSuccess;
        case PoeStatus::ERROR_INVALID_ARGUMENT:
        case PoeStatus::ERROR_CORIM_PARSE_FAILED:
        case PoeStatus::ERROR_QUOTE_PARSE_FAILED:
        case PoeStatus::ERROR_UNSUPPORTED_QUOTE_VERSION:
        case PoeStatus::ERROR_UNSUPPORTED_PLATFORM:
            return ExitCode::kInputFailure;
        case PoeStatus::ERROR_SIGNATURE_INVALID:
        case PoeStatus::ERROR_CERT_CHAIN_INVALID:
        case PoeStatus::ERROR_PIID_MISMATCH:
        case PoeStatus::ERROR_PIID_MISSING_IN_CORIM:
        case PoeStatus::ERROR_VALIDITY_INCONSISTENT:
            return ExitCode::kPolicyFailure;
        case PoeStatus::ERROR_OUT_OF_MEMORY:
        case PoeStatus::ERROR_INTERNAL:
            return ExitCode::kInternalFailure;
    }

    return ExitCode::kInternalFailure;
}

const char* error_class(ExitCode code) noexcept {
    switch (code) {
        case ExitCode::kSuccess:
            return "success";
        case ExitCode::kOperationalFailure:
            return "operational";
        case ExitCode::kInputFailure:
            return "input";
        case ExitCode::kPolicyFailure:
            return "policy";
        case ExitCode::kInternalFailure:
            return "internal";
    }

    return "internal";
}

const char* error_class(PoeStatus status) noexcept {
    auto code = from_poe_status(status);
    return error_class(code);
}

}  // namespace intel::dcap::poe::eval
