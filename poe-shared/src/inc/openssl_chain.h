/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "openssl_utils.h"

#include <cstddef>
#include <ctime>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::shared {

/**
 * Result of X.509 chain verification.
 *
 * `valid` is true when the certificate chain verifies. When an ordinary
 * `X509_verify_cert` path failure provides a diagnostic, `message` contains
 * the OpenSSL verification error code and description. Other invalid results
 * may not have a message. Setup and allocation failures throw
 * ChainVerificationError instead.
 */
struct X509ChainVerificationResult {
    bool valid = false;
    std::optional<std::string> message;
};

/**
 * Options for verify_x509_chain.
 *
 * When `verification_time` is non-null, certificate validity periods are
 * checked at that timestamp. When it is nullopt, certificate validity-period
 * checking is disabled by setting X509_V_FLAG_NO_CHECK_TIME.
 * `allow_partial_chain` enables OpenSSL's partial-chain policy; when false,
 * verification must build to a trusted anchor in the configured trust store.
 * `validate_chain_edges` validates issuer/subject matching and the signature
 * on each adjacent pair in the supplied chain span.
 */
struct X509ChainVerificationOptions {
    std::optional<std::time_t> verification_time;
    bool allow_partial_chain  = false;
    bool validate_chain_edges = false;
};

/**
 * Reports an X.509 chain verification setup or allocation failure.
 *
 * The diagnostic is decoded internally from OpenSSL's error queue when one is
 * available.
 */
class ChainVerificationError : public std::runtime_error {
public:
    explicit ChainVerificationError(std::string diagnostic);

    [[nodiscard]] const char* what() const noexcept override;

private:
    std::string diagnostic_;
};

/**
 * Validate the adjacent edges of a leaf-first X.509 chain.
 *
 * An issuer/subject mismatch or an edge signature failure returns a result with
 * `valid` false. Invalid setup, allocation failures, and OpenSSL parameter
 * failures throw ChainVerificationError.
 */
[[nodiscard]] X509ChainVerificationResult verify_x509_chain_edges(std::span<const X509Ptr> chain);

/**
 * Verify a leaf-first X.509 chain against a caller-owned trust store.
 *
 * `trusted_store` is caller-owned and non-owning. It must already be
 * configured before this call; this helper does not clear it, populate it, or
 * free it. The per-call partial-chain and time-verification options take
 * precedence over corresponding flags already set on the store, without
 * modifying the store itself. The store must remain valid for the duration of
 * this synchronous call. `chain` must be non-empty, and the span and pointed-to
 * certificates must remain valid for the duration of this call.
 *
 * Ordinary certificate/path failures return a result with `valid` false. When
 * the failure is reported by `X509_verify_cert`, `message` contains its
 * diagnostic. Invalid setup, allocation failures, and OpenSSL context or
 * parameter setup failures throw ChainVerificationError.
 */
[[nodiscard]] X509ChainVerificationResult verify_x509_chain(std::span<const X509Ptr> chain, X509_STORE* trusted_store,
                                                            const X509ChainVerificationOptions& options);

/**
 * Verify a leaf-first X.509 chain against explicit trust anchors.
 *
 * This helper creates an owning temporary X509_STORE, adds each certificate in
 * `trusted`, and delegates the common verification mechanics to the caller-owned-store
 * overload. An empty `trusted` span is allowed to reach verification and
 * normally produces a result with `valid` false rather than being treated as
 * an implicit trust decision. When non-empty, the span storage and pointed-to
 * certificates must remain valid for the duration of this synchronous call.
 *
 * Ordinary certificate/path failures return a result with `valid` false. When
 * the failure is reported by `X509_verify_cert`, `message` contains its
 * diagnostic. Invalid setup, allocation failures, and OpenSSL context or store
 * construction failures throw ChainVerificationError.
 */
[[nodiscard]] X509ChainVerificationResult verify_x509_chain(std::span<const X509Ptr> chain,
                                                            std::span<const X509Ptr> trusted,
                                                            const X509ChainVerificationOptions& options);

/**
 * Extract the leaf certificate's subject commonName (NID_commonName) from an
 * x5chain, where `x5chain[0]` is the leaf (per RFC 9360 conventions).
 *
 * Returns std::nullopt if the leaf certificate parses successfully but the
 * commonName is not present in its subject.
 *
 * Throws std::runtime_error if `x5chain` is empty or the leaf entry fails to
 * parse as DER-encoded X.509.
 */
[[nodiscard]] std::optional<std::string> extract_leaf_cn(const std::vector<std::vector<std::byte>>& x5chain);

/**
 * Extract the one-line subject name of each certificate in an x5chain, in
 * chain order.
 *
 * Each element is std::nullopt if the corresponding DER entry fails to parse
 * as X.509. The returned vector always has the same size as `x5chain`.
 */
[[nodiscard]] std::vector<std::optional<std::string>>
extract_subjects(const std::vector<std::vector<std::byte>>& x5chain);

}  // namespace intel::dcap::poe::shared
