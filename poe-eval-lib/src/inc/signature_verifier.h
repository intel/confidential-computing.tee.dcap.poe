/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "intel_dcap_poe.hpp"
#include "poe_corim_parser.h"

#include <chrono>
#include <string>

namespace intel::dcap::poe::eval_lib {

/**
 * @brief Verifies the COSE_Sign1 signature of a signed CoRIM.
 *
 * Uses the certificate chain (x5chain) embedded in the CoRIM to verify the
 * ECDSA signature over the serialised Sig_Structure.  The hash algorithm is
 * inferred from the EC curve of the leaf certificate (P-256→SHA-256, P-384→SHA-384, P-521→SHA-512).
 */
class SignatureVerifier {
public:
    SignatureVerifier()  = default;
    ~SignatureVerifier() = default;

    SignatureVerifier(const SignatureVerifier&)            = delete;
    SignatureVerifier& operator=(const SignatureVerifier&) = delete;
    SignatureVerifier(SignatureVerifier&&)                 = default;
    SignatureVerifier& operator=(SignatureVerifier&&)      = default;

    /**
     * @brief Verify the CoRIM signature and build the PEM-encoded cert chain.
     *
     * @param[in]  corimData       Parsed CoRIM data (x5chain, sigStructure, signature).
     * @param[out] certChainPemOut Ordered PEM concatenation (leaf first, root last)
     *                            on PoeStatus::OK; unchanged otherwise.
     * @return PoeStatus::OK on success, or PoeStatus::ERROR_SIGNATURE_INVALID /
     *         PoeStatus::ERROR_CERT_CHAIN_INVALID on failure.
     *
     * @warning TRUST MODEL: The current implementation uses the root certificate
     *          embedded in the CoRIM x5chain as the trust anchor. This means
     *          verification confirms the signature is *consistent* with the
     *          embedded chain but does NOT prove the chain is trustworthy —
     *          an attacker who controls the CoRIM could supply a self-signed
     *          root and pass verification. Production callers must supply an
     *          out-of-band trust store or pinned root CA certificate.
     */
    [[nodiscard]] PoeStatus verify(const CorimData& corim_data, std::string& cert_chain_pem_out,
                                   std::chrono::system_clock::time_point& max_cert_not_before,
                                   std::chrono::system_clock::time_point& min_cert_not_after) const;
};

}  // namespace intel::dcap::poe::eval_lib
