/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstdint>
#include <ctime>
#include <optional>
#include <string>
#include <vector>

namespace intel::tools::poe {

/**
 * An ordered X.509 certificate chain, leaf first, root last.
 * Each entry is the DER-encoded certificate as it should appear on the
 * wire (COSE x5chain, RFC 9360 §2).
 */
struct CertChain {
    std::vector<std::vector<uint8_t>> der;
};

struct ChainValidityWindow {
    std::time_t notBefore = 0;
    std::time_t notAfter  = 0;
    std::string limitingNotBeforeSubject;
    std::string limitingNotAfterSubject;
};

/**
 * Load a multi-certificate PEM bundle from `bundle_path`.
 *
 * Validates that the certificates are in leaf-to-root order:
 * for every consecutive pair (i, i+1), `issuer(i) == subject(i+1)`.
 * Does NOT perform signature verification — the verifier-side does that
 * with its own trust anchors.
 *
 * DER-equal duplicate certificates are silently dropped. Order is
 * preserved.
 *
 * Throws std::runtime_error with `[ERROR]: ... '<path>'` on failure
 * (missing/unreadable file, no certs, malformed PEM, wrong order).
 */
CertChain load_cert_chain_pem(const std::string& bundle_path);

/**
 * Verify the leaf (first cert) uses an EC P-384 public key, which is the
 * only curve the PoE generator currently signs with (COSE algorithm ES384).
 *
 * `source_path` is used only for error messages.
 *
 * Throws std::runtime_error on mismatch.
 */
void assert_leaf_supports_es384(const CertChain& chain,
                                const std::string& source_path);

/**
 * Reject a chain whose total DER size exceeds
 * `constants::kMaxX5ChainEncodedBytes`.
 *
 * Throws std::runtime_error when the cap is exceeded.
 */
void assert_x5chain_size_within_cap(const CertChain& chain,
                                    const std::string& source_path);

/**
 * Drop the trailing certificate iff it is self-signed and the chain has
 * at least two certificates (so the chain is never emptied).
 */
void strip_self_signed_root(CertChain& chain, const std::string& source_path);

ChainValidityWindow compute_chain_validity_window(
    const CertChain& chain, const std::string& source_path);

std::optional<std::string> extract_leaf_common_name(
    const CertChain& chain, const std::string& source_path);

}  // namespace intel::tools::poe
