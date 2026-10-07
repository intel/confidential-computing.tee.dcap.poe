/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "intel_dcap_poe.hpp"

#include <chrono>
#include <cstddef>
#include <span>
#include <string>
#include <vector>
#include <optional>

namespace intel::dcap::poe::eval_lib {

/**
 * @brief Parsed fields extracted from a signed CoRIM endorsement.
 *
 * All fields are populated only after a successful CorimParser::parse() call.
 */
struct CorimData {
    /// DER-encoded certificates forming the x5chain, leaf first, root last.
    std::vector<std::vector<std::byte>> x5chain;

    /// COSE Sig_Structure bytes: CBOR-encoded ["Signature1", protected_bstr, b"", payload_bstr].
    /// This is the exact byte sequence over which the COSE_Sign1 signature was computed.
    std::vector<std::byte> sigStructure;

    /// Raw signature bytes (extracted from the signed CoRIM outer envelope).
    std::vector<std::byte> signature;

    /// Algorithm ID used for signing (from the COSE protected header)
    int32_t algId;

    /// Key identifier from the COSE header (protected or unprotected).
    std::vector<std::byte> kid;

    /// Platform Instance Identifier claim.
    std::string platformInstanceId;

    /// True when the profile used the accepted legacy untagged text-string encoding.
    bool legacyProfileEncoding = false;

    std::string ownerName;

    std::string signerName;

    std::optional<std::string> refreshUri;

    /// Validity start date.
    std::chrono::system_clock::time_point issuedAt;

    /// Validity end date.
    std::chrono::system_clock::time_point expiresAt;
};

/**
 * @brief Parses a COSE_Sign1 signed CoRIM and extracts POE fields.
 *
 * The CoRIM is expected to carry:
 *  - a COSE_Sign1 outer envelope,
 *  - an x5chain header with the signing certificate chain,
 *  - a CoRIM payload with a PIID triples-map entry,
 *  - validity (iat / exp) claims.
 */
class CorimParser {
public:
    CorimParser()  = default;
    ~CorimParser() = default;

    CorimParser(const CorimParser&)            = delete;
    CorimParser& operator=(const CorimParser&) = delete;
    CorimParser(CorimParser&&)                 = default;
    CorimParser& operator=(CorimParser&&)      = default;

    /**
     * @brief Parse the supplied signed CoRIM bytes.
     *
     * @param[in]  corim_bytes Raw bytes of the signed CoRIM (COSE_Sign1 envelope).
     * @param[out] out         Populated on PoeStatus::OK; unchanged otherwise.
     * @return PoeStatus::OK on success, or an error code.
     */
    [[nodiscard]] PoeStatus parse(std::span<const std::byte> corim_bytes, CorimData& out) const;
};

}  // namespace intel::dcap::poe::eval_lib
