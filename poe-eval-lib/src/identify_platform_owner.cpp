/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "intel_dcap_poe.hpp"

#include "poe_corim_parser.h"
#include "quote_parser/quote_parser.h"
#include "signature_verifier.h"

#include <algorithm>
#include <chrono>

namespace intel::dcap::poe {

namespace {

// Hard upper bounds on untrusted input sizes.
// Reject oversized buffers immediately to prevent OOM before any parsing.
constexpr std::size_t MAX_CORIM_SIZE_BYTES = 1u * 1024u * 1024u;  // 1 MB
constexpr std::size_t MAX_QUOTE_SIZE_BYTES = 32u * 1024u;         // 32 KB

PoeStatus identify_platform_owner_inner(const PoeInput& input, PoeOutput& output) noexcept {
    // --- Input validation ---
    if (input.signedCorim.empty() || input.quote.empty()) {
        return PoeStatus::ERROR_INVALID_ARGUMENT;
    }

    // Reject oversized inputs before allocating any memory.
    if (input.signedCorim.size() > MAX_CORIM_SIZE_BYTES || input.quote.size() > MAX_QUOTE_SIZE_BYTES) {
        return PoeStatus::ERROR_INVALID_ARGUMENT;
    }

    // --- Parse signed CoRIM ---
    eval_lib::CorimData corim_data{};
    eval_lib::CorimParser corim_parser{};

    const auto corim_status = corim_parser.parse(input.signedCorim, corim_data);
    if (corim_status != PoeStatus::OK) {
        return corim_status;
    }

    // --- 3. Verify CoRIM signature ---
    eval_lib::SignatureVerifier sig_verifier{};
    std::string cert_chain_pem;

    using TP = std::chrono::system_clock::time_point;
    TP cert_not_before{};
    TP cert_not_after{};

    const auto sig_status = sig_verifier.verify(corim_data, cert_chain_pem, cert_not_before, cert_not_after);
    if (sig_status != PoeStatus::OK) {
        return sig_status;
    }

    // Compute effective validity window:
    // effectiveNotBefore := max(rim-validity.not-before, max(cert.notBefore for cert in x5chain))
    // effectiveNotAfter  := min(rim-validity.not-after, min(cert.notAfter for cert in x5chain))
    const TP effective_not_before = std::max(corim_data.issuedAt, cert_not_before);
    const TP effective_not_after  = std::min(corim_data.expiresAt, cert_not_after);

    // --- Enforce validity window ---
    if (effective_not_before >= effective_not_after) {
        return PoeStatus::ERROR_VALIDITY_INCONSISTENT;
    }

    // --- Parse quote ---
    intel::dcap::poe::shared::Quote shared_quote;
    try {
        shared_quote = intel::dcap::poe::shared::parse_quote(input.quote);
    } catch (const intel::dcap::poe::shared::UnsupportedQuoteVersionException&) {
        return PoeStatus::ERROR_UNSUPPORTED_QUOTE_VERSION;
    } catch (const intel::dcap::poe::shared::ParserException&) {
        return PoeStatus::ERROR_QUOTE_PARSE_FAILED;
    }

    // --- Cross-validate PIID ---
    if (corim_data.platformInstanceId != shared_quote.platformInstanceId) {
        return PoeStatus::ERROR_PIID_MISMATCH;
    }

    // --- Populate output ---
    output.signingCertChainPem  = std::move(cert_chain_pem);
    output.platformInstanceId   = corim_data.platformInstanceId;
    output.endorsementNotBefore = corim_data.issuedAt;
    output.endorsementNotAfter  = corim_data.expiresAt;
    output.ownerName            = corim_data.ownerName;
    output.signerName           = corim_data.signerName;
    output.refreshUri           = corim_data.refreshUri;
    output.effectiveNotBefore   = effective_not_before;
    output.effectiveNotAfter    = effective_not_after;

    return PoeStatus::OK;
}

}  // namespace

PoeStatus IdentifyPlatformOwner(const PoeInput& input, PoeOutput& output) noexcept {
    try {
        return identify_platform_owner_inner(input, output);
    } catch (const std::bad_alloc&) {
        return PoeStatus::ERROR_OUT_OF_MEMORY;
    } catch (...) {
        return PoeStatus::ERROR_INTERNAL;
    }
}

}  // namespace intel::dcap::poe
