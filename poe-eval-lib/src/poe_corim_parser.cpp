/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_corim_parser.h"

#include "cbor/cbor_corim_parser.h"  // intel::sgx::dcap::tee::cbor::CorimParser
#include "cbor/cbor_exceptions.h"
#include "cbor/corim.h"
#include "poe_payload.h"
#include "utility.h"
#include "logging.h"

#include <chrono>
#include <cstddef>
#include <limits>
#include <regex>
#include <vector>

namespace intel::dcap::poe::eval_lib {

namespace {

// COSE header parameter 3 (content-type) MUST be this exact media type for a POE CoRIM.
constexpr const char* EXPECTED_CONTENT_TYPE = "application/rim+cbor";

// Extract a time_point from a CBOR uint that represents epoch seconds.
// Bounds-check before the cast: std::chrono::seconds::rep is signed (int64_t),
// so values above INT64_MAX would overflow and produce undefined behaviour.
std::chrono::system_clock::time_point epoch_sec_to_time_point(uint64_t epoch_sec) {
    static constexpr uint64_t MAX_EPOCH_SEC =
        static_cast<uint64_t>(std::numeric_limits<std::chrono::seconds::rep>::max());
    if (epoch_sec > MAX_EPOCH_SEC) {
        poe_throw_error<cbor::ParseException>("CoRIM validity timestamp out of representable range: {}", epoch_sec);
    }
    return std::chrono::system_clock::time_point{
        std::chrono::seconds{static_cast<std::chrono::seconds::rep>(epoch_sec)}};
}

// Validate that the profile key strictly matches "tag:intel.com,2026:tee.poe#<major>.<minor>"
// and major is 1 (the only supported major version).
bool validate_profile_version(const std::string& p_str) {
    // Pattern to strictly match "tag:intel.com,2026:tee.poe#<major>.<minor>"
    // where major and minor are bare decimal integers with no leading zeros.
    static const std::regex profile_regex("^tag:intel\\.com,2026:tee\\.poe#(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)$");

    std::smatch match;
    if (!std::regex_match(p_str, match, profile_regex)) {
        return false;
    }

    try {
        uint32_t major_version = static_cast<uint32_t>(std::stoul(match[1].str()));
        // Verifier rejects unknown <major>; accepts any <minor>.
        return major_version == 1;
    } catch (...) {
        return false;
    }
}

std::vector<uint8_t> extract_piid_bytes(const std::vector<PoeStatefulEnvironmentRecord>& conditions) {
    static const std::vector<uint8_t> piid_oid_der = {0x60, 0x86, 0x48, 0x01, 0x86, 0xF8,
                                                      0x4D, 0x01, 0x0D, 0x02, 0x06, 0x01};

    for (const auto& cond : conditions) {
        if (cond.environment.id.data != piid_oid_der) continue;

        if (cond.measurements.empty()) {
            poe_throw_error<PiidMissingException>("PIID measurements empty");
        }

        return cond.measurements[0].piid;
    }

    poe_throw_error<PiidMissingException>("PIID OID environment record missing");
}

std::string extract_owner_name(const std::vector<PoeEndorsedTripleRecord>& endorsements) {
    static const std::vector<uint8_t> owner_oid_der = {0x60, 0x86, 0x48, 0x01, 0x86, 0xF8,
                                                       0x4D, 0x01, 0x0D, 0x02, 0x0C, 0x01};

    for (const auto& end : endorsements) {
        if (end.environment.id.data != owner_oid_der) continue;

        if (end.measurements.empty()) {
            poe_throw_error<cbor::ParseException>("Endorsement record measurements empty");
        }

        return end.measurements[0].ownerName;
    }

    poe_throw_error<cbor::ParseException>("No endorsement record with valid OID");
}

}  // namespace

PoeStatus CorimParser::parse(std::span<const std::byte> corim_bytes, CorimData& out) const {
    if (corim_bytes.empty()) {
        return PoeStatus::ERROR_INVALID_ARGUMENT;
    }

    // Convert std::span<const std::byte> to std::vector<uint8_t> for the QVL API.
    std::vector<uint8_t> raw_corim(reinterpret_cast<const uint8_t*>(corim_bytes.data()),
                                   reinterpret_cast<const uint8_t*>(corim_bytes.data()) + corim_bytes.size());

    try {
        // Parse into a local tmp — out is only updated on complete success,
        // honouring the API contract that out is unchanged on any failure.
        CorimData tmp;
        cbor::CorimParser qvl_parser;

        // parse_corim_base fills header (protectedHeader, x5chain, protectedBytes)
        // and signature; payloadCbor holds the decoded payload.
        auto corim = qvl_parser.parse_corim_base<PoePayload>(raw_corim);

        // --- Content-Type Validation ---
        if (corim->header.protectedHeader.contentType != EXPECTED_CONTENT_TYPE) {
            return PoeStatus::ERROR_CORIM_PARSE_FAILED;
        }

        // Deserialise CBOR payload into the structured PoePayload model.
        corim->payload = PoePayload::parse(corim->payloadCbor);

        // --- Profile Validation ---
        if (!validate_profile_version(corim->payload.profile)) {
            return PoeStatus::ERROR_CORIM_PARSE_FAILED;
        }
        tmp.legacyProfileEncoding = corim->payload.legacyProfileEncoding;

        // --- x5chain (DER-encoded certificates, leaf first) ---
        for (const auto& der : corim->header.unprotectedHeader.x5b) {
            tmp.x5chain.emplace_back(reinterpret_cast<const std::byte*>(der.data()),
                                     reinterpret_cast<const std::byte*>(der.data()) + der.size());
        }

        if (tmp.x5chain.empty()) {
            return PoeStatus::ERROR_CERT_CHAIN_INVALID;
        }

        // --- Sig_Structure (bytes over which the signature was computed) ---
        const auto& pb = corim->protectedBytes;
        tmp.sigStructure.assign(reinterpret_cast<const std::byte*>(pb.data()),
                                reinterpret_cast<const std::byte*>(pb.data()) + pb.size());

        // --- Raw COSE signature bytes ---
        const auto& sig = corim->signature;
        tmp.signature.assign(reinterpret_cast<const std::byte*>(sig.data()),
                             reinterpret_cast<const std::byte*>(sig.data()) + sig.size());

        // --- Key identifier ---
        tmp.kid.assign(reinterpret_cast<const std::byte*>(corim->header.protectedHeader.kid.data()),
                       reinterpret_cast<const std::byte*>(corim->header.protectedHeader.kid.data()) +
                           corim->header.protectedHeader.kid.size());

        // --- Algorithm ID ---
        tmp.algId = corim->header.protectedHeader.algId;

        // --- Extracted fields from the structured payload model ---
        tmp.issuedAt  = epoch_sec_to_time_point(corim->payload.rimValidity.notBefore);
        tmp.expiresAt = epoch_sec_to_time_point(corim->payload.rimValidity.notAfter);

        const auto& poe_comid = corim->payload.poeComid;

        // Verify that CoMID contains exactly one conditional-endorsement-triples record under this profile.
        if (poe_comid.triples.conditionalEndorsementTriples.size() != 1) {
            return PoeStatus::ERROR_CORIM_PARSE_FAILED;
        }

        const auto& cond_end_triple = poe_comid.triples.conditionalEndorsementTriples[0];

        // Extract PIID
        const std::vector<uint8_t> piid_bytes = extract_piid_bytes(cond_end_triple.conditions);

        if (piid_bytes.empty()) {
            return PoeStatus::ERROR_PIID_MISSING_IN_CORIM;
        }

        if (!is_valid_piid_length(piid_bytes.size())) {
            return PoeStatus::ERROR_CORIM_PARSE_FAILED;
        }

        tmp.platformInstanceId =
            bytes_to_piid(std::span(reinterpret_cast<const std::byte*>(piid_bytes.data()), piid_bytes.size()));

        // Extract Owner Name
        const std::string owner_name = extract_owner_name(cond_end_triple.endorsements);

        if (owner_name.empty()) {
            return PoeStatus::ERROR_CORIM_PARSE_FAILED;
        }

        tmp.ownerName  = owner_name;
        tmp.signerName = corim->header.protectedHeader.signerName;
        tmp.refreshUri = corim->header.protectedHeader.distributionPointUrl;

        // All fields parsed successfully — commit to output.
        out = std::move(tmp);
    } catch (const PiidMissingException&) {
        return PoeStatus::ERROR_PIID_MISSING_IN_CORIM;
    } catch (const cbor::ParseException&) {
        return PoeStatus::ERROR_CORIM_PARSE_FAILED;
    }

    return PoeStatus::OK;
}

}  // namespace intel::dcap::poe::eval_lib
