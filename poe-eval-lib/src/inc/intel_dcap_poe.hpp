/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

/**
 * @file intel_dcap_poe.hpp
 * @brief Public API for the Platform Ownership Endorsement (POE) library.
 *
 * ## Purpose
 * Verify a Platform Ownership Endorsement (signed CoRIM with x5chain) and
 * extract the ownership identity from an accompanying TEE quote so that a
 * relying party can attest who has physical possession of the Confidential
 * Computing platform.  This mitigates risks from physical attacks such as
 * tee.fail.
 *
 * ## Single entry point
 * @ref intel::dcap::poe::IdentifyPlatformOwner
 */
#include <chrono>
#include <cstddef>
#include <span>
#include <string>
#include <optional>

// Visibility macros —————————————————————————————————————————————————————————
#ifndef _MSC_VER
#define POE_API __attribute__((visibility("default")))
#elif defined(POE_LIBRARY_EXPORTS)
#define POE_API __declspec(dllexport)
#elif defined(POE_LIBRARY_STATIC)
#define POE_API
#else
#define POE_API __declspec(dllimport)
#endif
// ————————————————————————————————————————————————————————————————————————————

namespace intel::dcap::poe {

/**
 * @brief Status codes returned by the POE library.
 *
 * Zero value indicates success.
 * Negative values indicate error conditions.
 */
enum class PoeStatus : int {
    // ── Success ───────────────────────────────────────────────────────────
    OK = 0,  ///< Operation completed successfully.

    // ── Input / parsing errors ────────────────────────────────────────────
    ERROR_INVALID_ARGUMENT          = -1,  ///< One or more input arguments are null or empty.
    ERROR_CORIM_PARSE_FAILED        = -2,  ///< Failed to parse the signed CoRIM structure.
    ERROR_QUOTE_PARSE_FAILED        = -3,  ///< Failed to parse the quote.
    ERROR_UNSUPPORTED_QUOTE_VERSION = -4,  ///< Quote version is not supported (expected SGX v3, TDX v4/v5).
    ERROR_UNSUPPORTED_PLATFORM      = -5,  ///< Recognized quote version whose platform is out of scope.

    // ── Signature errors ─────────────────────────────────────────────────
    ERROR_SIGNATURE_INVALID  = -10,  ///< POE signature verification failed.
    ERROR_CERT_CHAIN_INVALID = -11,  ///< x5chain in the CoRIM is malformed or inconsistent.

    // ── Endorsement / PIID mismatch ───────────────────────────────────────
    ERROR_PIID_MISMATCH         = -20,  ///< PIID from endorsement does not match PIID in quote.
    ERROR_PIID_MISSING_IN_CORIM = -21,  ///< PIID field not found in CoRIM.

    // ── Temporal validity ─────────────────────────────────────────────────
    ERROR_VALIDITY_INCONSISTENT = -30,  ///< POE effective validity window empty or inconsistent.

    // ── Resource errors ──────────────────────────────────────────────────
    ERROR_OUT_OF_MEMORY = -40,  ///< Memory allocation failure.

    // ── Internal / unexpected failures ───────────────────────────────────
    ERROR_INTERNAL = -99,  ///< Unexpected internal library error.
};

/**
 * @brief Input parameters for IdentifyPlatformOwner().
 */
struct PoeInput {
    /// Signed CoRIM containing the Platform Ownership Endorsement and x5chain.
    /// The caller retains ownership; the buffer must remain valid for the
    /// duration of the call.
    std::span<const std::byte> signedCorim;

    /// Raw quote bytes (SGX v3 / TDX v4 / TDX v5).
    /// The caller retains ownership; the buffer must remain valid for the
    /// duration of the call.
    std::span<const std::byte> quote;
};

/**
 * @brief Output produced by a successful IdentifyPlatformOwner() call.
 *
 * @note REQ: [eval lib] Output struct is unspecified on non-OK return.
 * On any non-OK return the library MAY leave PoeOutput untouched, partially
 * written, or default-constructed; callers MUST NOT read any field.
 */
struct PoeOutput {
    /// Ordered PEM concatenation of the signing certificate chain extracted
    /// from the x5chain field of the signed CoRIM (leaf first, root last).
    std::string signingCertChainPem;

    /// Platform Instance Identifier extracted and cross-validated between the
    /// CoRIM endorsement and the quote.
    ///
    /// Represented as lowercase unseparated hex (32 chars for a 16-byte PIID,
    /// 64 chars for a 32-byte PIID).
    std::string platformInstanceId;

    std::string ownerName;

    std::string signerName;

    std::optional<std::string> refreshUri;

    /// Validity start date of the POE as recorded in the CoRIM.
    std::chrono::system_clock::time_point endorsementNotBefore;

    /// Validity end date of the POE as recorded in the CoRIM.
    std::chrono::system_clock::time_point endorsementNotAfter;

    std::chrono::system_clock::time_point effectiveNotBefore;

    std::chrono::system_clock::time_point effectiveNotAfter;
};

/**
 * @brief Verify a Platform Ownership Endorsement and extract ownership identity.
 *
 * This is the single public function exposed by the POE library.
 *
 * @param[in]  input   Immutable view of the signed CoRIM and raw quote bytes.
 * @param[out] output  Populated on @ref PoeStatus::OK; undefined otherwise.
 *
 * @return @ref PoeStatus::OK on success, or an appropriate error code.
 *
 * @note This function is thread-safe provided that the caller does not
 *       concurrently modify the memory referenced by @p input.
 */
[[nodiscard]] POE_API PoeStatus IdentifyPlatformOwner(const PoeInput& input, PoeOutput& output) noexcept;

}  // namespace intel::dcap::poe
