/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

/**
 * Information about a signing identity derived from a PEM file.
 *
 *  - `kid`        : SHA-384 COSE Key Thumbprint (RFC 9679) of the signing
 *                   public key. Always 48 bytes (SHA-384 output size). This is
 *                   the COSE `kid` (header label 4).
 *  - `signerName` : The Common Name (CN) from the certificate subject when
 *                   the source PEM is an X.509 certificate and a CN is
 *                   present. std::nullopt otherwise (including when the
 *                   source PEM is a bare public key).
 */
struct DerivedSignerInfo {
    std::vector<uint8_t>       kid;
    std::optional<std::string> signerName;
};

/**
 * Load a PEM file and derive the signer info from it.
 *
 * The file may contain either:
 *  - a SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`), or
 *  - an X.509 certificate (`-----BEGIN CERTIFICATE-----`) — in which case the
 *    public key is extracted from the cert and `signerName` is populated from
 *    the subject's CN if any is present.
 *
 * Throws std::runtime_error with a message shaped as
 *  "[ERROR]: <what> '<path>'" on any failure (missing/unreadable file,
 *  unrecognised PEM type, SPKI serialization or digest error).
 */
DerivedSignerInfo derive_signer_info_from_pem(const std::string& pem_path);

/**
 * Compute the COSE `kid` (SHA-384 COSE Key Thumbprint, RFC 9679) of the public
 * key in a DER-encoded X.509 certificate. Used to cross-check the kid against
 * the leaf of a chain supplied via --x5chain.
 *
 * `source_path` is used only for error messages.
 *
 * Throws std::runtime_error on parse or digest failure.
 */
std::vector<uint8_t> compute_kid_from_cert_der(
    const std::vector<uint8_t>& cert_der, const std::string& source_path);

}  // namespace intel::dcap::poe::gen
