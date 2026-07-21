/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "exit_code.h"

namespace intel::dcap::poe::eval {

ToolStatus to_tool_status(PoeStatus status) noexcept {
    switch (status) {
        case PoeStatus::OK:
            return ToolStatus::kOk;
        case PoeStatus::ERROR_INVALID_ARGUMENT:
            return ToolStatus::kErrorInvalidArgument;
        case PoeStatus::ERROR_CORIM_PARSE_FAILED:
            return ToolStatus::kErrorCorimParseFailed;
        case PoeStatus::ERROR_QUOTE_PARSE_FAILED:
            return ToolStatus::kErrorQuoteParseFailed;
        case PoeStatus::ERROR_UNSUPPORTED_QUOTE_VERSION:
            return ToolStatus::kErrorUnsupportedQuoteVersion;
        case PoeStatus::ERROR_UNSUPPORTED_PLATFORM:
            return ToolStatus::kErrorUnsupportedPlatform;
        case PoeStatus::ERROR_SIGNATURE_INVALID:
            return ToolStatus::kErrorSignatureInvalid;
        case PoeStatus::ERROR_CERT_CHAIN_INVALID:
            return ToolStatus::kErrorCertChainInvalid;
        case PoeStatus::ERROR_PIID_MISMATCH:
            return ToolStatus::kErrorPiidMismatch;
        case PoeStatus::ERROR_PIID_MISSING_IN_CORIM:
            return ToolStatus::kErrorPiidMissingInCorim;
        case PoeStatus::ERROR_VALIDITY_INCONSISTENT:
            return ToolStatus::kErrorValidityInconsistent;
        case PoeStatus::ERROR_OUT_OF_MEMORY:
            return ToolStatus::kErrorOutOfMemory;
        case PoeStatus::ERROR_INTERNAL:
            return ToolStatus::kErrorInternal;
    }
    return ToolStatus::kErrorInternal;
}

ExitCode to_exit_code(ToolStatus status) noexcept {
    switch (status) {
        case ToolStatus::kOk:
            return ExitCode::kSuccess;

        case ToolStatus::kErrorInvalidArgument:
        case ToolStatus::kErrorCorimParseFailed:
        case ToolStatus::kErrorQuoteParseFailed:
        case ToolStatus::kErrorUnsupportedQuoteVersion:
        case ToolStatus::kErrorUnsupportedPlatform:
            return ExitCode::kInputFailure;

        case ToolStatus::kErrorSignatureInvalid:
        case ToolStatus::kErrorCertChainInvalid:
        case ToolStatus::kErrorPiidMismatch:
        case ToolStatus::kErrorPiidMissingInCorim:
        case ToolStatus::kErrorValidityInconsistent:
        case ToolStatus::kErrorPoeNotValidAtTimestamp:
        case ToolStatus::kErrorPoeCertChainNotAnchored:
        case ToolStatus::kErrorDebugSignerRefused:
            return ExitCode::kPolicyFailure;

        case ToolStatus::kErrorOutOfMemory:
        case ToolStatus::kErrorInternal:
            return ExitCode::kInternalFailure;

        case ToolStatus::kErrorOutputWriteFailed:
            return ExitCode::kOperationalFailure;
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

std::string status_to_string(ToolStatus status) {
    switch (status) {
        case ToolStatus::kOk:
            return "OK";
        case ToolStatus::kErrorInvalidArgument:
            return "ERROR_INVALID_ARGUMENT";
        case ToolStatus::kErrorCorimParseFailed:
            return "ERROR_CORIM_PARSE_FAILED";
        case ToolStatus::kErrorQuoteParseFailed:
            return "ERROR_QUOTE_PARSE_FAILED";
        case ToolStatus::kErrorUnsupportedQuoteVersion:
            return "ERROR_UNSUPPORTED_QUOTE_VERSION";
        case ToolStatus::kErrorUnsupportedPlatform:
            return "ERROR_UNSUPPORTED_PLATFORM";
        case ToolStatus::kErrorSignatureInvalid:
            return "ERROR_SIGNATURE_INVALID";
        case ToolStatus::kErrorCertChainInvalid:
            return "ERROR_CERT_CHAIN_INVALID";
        case ToolStatus::kErrorPiidMismatch:
            return "ERROR_PIID_MISMATCH";
        case ToolStatus::kErrorPiidMissingInCorim:
            return "ERROR_PIID_MISSING_IN_CORIM";
        case ToolStatus::kErrorValidityInconsistent:
            return "ERROR_VALIDITY_INCONSISTENT";
        case ToolStatus::kErrorOutOfMemory:
            return "ERROR_OUT_OF_MEMORY";
        case ToolStatus::kErrorInternal:
            return "ERROR_INTERNAL";
        case ToolStatus::kErrorPoeNotValidAtTimestamp:
            return "ERROR_POE_NOT_VALID_AT_TIMESTAMP";
        case ToolStatus::kErrorPoeCertChainNotAnchored:
            return "ERROR_POE_CERT_CHAIN_NOT_ANCHORED";
        case ToolStatus::kErrorOutputWriteFailed:
            return "ERROR_OUTPUT_WRITE_FAILED";
        case ToolStatus::kErrorDebugSignerRefused:
            return "ERROR_DEBUG_SIGNER_REFUSED";
        default:
            return "UNKNOWN_ERROR(" + std::to_string(static_cast<int>(status)) + ")";
    }
}

std::string status_description(ToolStatus status) {
    switch (status) {
        case ToolStatus::kOk:
            return "Platform ownership verified successfully.";
        case ToolStatus::kErrorInvalidArgument:
            return "One or more input files are missing or empty.";
        case ToolStatus::kErrorCorimParseFailed:
            return "Failed to parse the signed CoRIM structure.";
        case ToolStatus::kErrorQuoteParseFailed:
            return "Failed to parse the TEE quote.";
        case ToolStatus::kErrorUnsupportedQuoteVersion:
            return "Quote version not supported (expected SGX v3, TDX v4/v5).";
        case ToolStatus::kErrorUnsupportedPlatform:
            return "PCK certificate does not contain a PIID — E3/client platform not supported.";
        case ToolStatus::kErrorSignatureInvalid:
            return "CoRIM signature verification failed.";
        case ToolStatus::kErrorCertChainInvalid:
            return "x5chain in the CoRIM is malformed or the certificate chain is invalid.";
        case ToolStatus::kErrorPiidMismatch:
            return "PIID in the endorsement does not match the PIID in the quote — platforms differ.";
        case ToolStatus::kErrorPiidMissingInCorim:
            return "PIID field not found in the CoRIM endorsement.";
        case ToolStatus::kErrorValidityInconsistent:
            return "The validity windows of the CoRIM and signing certificates are inconsistent (empty intersection).";
        case ToolStatus::kErrorOutOfMemory:
            return "System memory allocation failed.";
        case ToolStatus::kErrorInternal:
            return "Unexpected internal library error.";
        case ToolStatus::kErrorPoeNotValidAtTimestamp:
            return "POE not valid at verification timestamp.";
        case ToolStatus::kErrorPoeCertChainNotAnchored:
            return "Certificate chain path validation failed against trust anchor.";
        case ToolStatus::kErrorOutputWriteFailed:
            return "Failed to write output file.";
        case ToolStatus::kErrorDebugSignerRefused:
            return "POE was signed by a [DEBUG] identity and is refused as evidence of platform ownership.";
        default:
            return "Unknown error.";
    }
}

}  // namespace intel::dcap::poe::eval
