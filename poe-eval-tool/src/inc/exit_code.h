/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "intel_dcap_poe.hpp"

#include <string>

namespace intel::dcap::poe::eval {

enum class ExitCode : int {
    kSuccess            = 0,
    kOperationalFailure = 1,
    kInputFailure       = 2,
    kPolicyFailure      = 3,
    kInternalFailure    = 4,
};

enum class ToolStatus : int {
    kOk                           = 0,
    kErrorInvalidArgument         = -1,
    kErrorCorimParseFailed        = -2,
    kErrorQuoteParseFailed        = -3,
    kErrorUnsupportedQuoteVersion = -4,
    kErrorUnsupportedPlatform     = -5,
    kErrorSignatureInvalid        = -10,
    kErrorCertChainInvalid        = -11,
    kErrorPoeCertChainNotAnchored = -12,
    kErrorDebugSignerRefused      = -13,
    kErrorPiidMismatch            = -20,
    kErrorPiidMissingInCorim      = -21,
    kErrorValidityInconsistent    = -30,
    kErrorPoeNotValidAtTimestamp  = -31,
    kErrorOutOfMemory             = -40,
    kErrorInternal                = -99,
    kErrorOutputWriteFailed       = -100,
};

[[nodiscard]] ToolStatus to_tool_status(PoeStatus status) noexcept;
[[nodiscard]] ExitCode to_exit_code(ToolStatus status) noexcept;

[[nodiscard]] const char* error_class(ExitCode code) noexcept;
[[nodiscard]] inline const char* error_class(ToolStatus status) noexcept {
    auto code = to_exit_code(status);
    return error_class(code);
}

[[nodiscard]] std::string status_to_string(ToolStatus status);
[[nodiscard]] std::string status_description(ToolStatus status);

}  // namespace intel::dcap::poe::eval
