/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "signature_verifier.h"
#include "utility.h"
#include "openssl_chain.h"

#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval_lib {

namespace {

// ── Convert COSE raw r||s signature to DER ECDSA_SIG ─────────────────────────
// COSE (RFC 8152) encodes ECDSA signatures as r || s (each half-len bytes).
// OpenSSL EVP_DigestVerify expects a DER-encoded ECDSA_SIG when the key is EC.
// expected_coord_len: the expected byte length of each coordinate (r or s).
//   P-256 → 32, P-384 → 48, P-521 → 66.  Pass 0 to skip the length check.
shared::ECDSASigPtr cose_ecdsa_to_der(const std::vector<std::byte>& cose_sig, std::size_t expected_coord_len) {
    const std::size_t total_len = cose_sig.size();
    if (total_len == 0 || total_len % 2 != 0) {
        return nullptr;
    }
    // SEC: Bound total_len before any arithmetic or int cast.
    // The largest supported COSE ECDSA signature is P-521: 66 bytes per
    // coordinate → 132 bytes total.  Reject anything above this threshold
    // unconditionally so that half_len is provably ≤ 66 and the subsequent
    // static_cast<int>(half_len) passed to BN_bin2bn cannot overflow or
    // truncate, even if expected_coord_len is 0 (non-EC caller path).
    static constexpr std::size_t MAX_COSE_ECDSA_BYTES = 132;  // P-521: 66 * 2
    if (total_len > MAX_COSE_ECDSA_BYTES) {
        return nullptr;
    }

    // Enforce the exact r||s size for the key's curve so that non-canonical
    // encodings (e.g., extra leading zeros, truncated coordinates) are rejected.
    if (expected_coord_len != 0 && total_len != expected_coord_len * 2) {
        return nullptr;
    }
    const std::size_t half_len = total_len / 2;

    const auto* raw = reinterpret_cast<const unsigned char*>(cose_sig.data());

    shared::ECDSASigPtr sig(ECDSA_SIG_new());
    if (!sig) {
        return nullptr;
    }

    shared::BIGNUMPtr r(BN_bin2bn(raw, static_cast<int>(half_len), nullptr));
    shared::BIGNUMPtr s(BN_bin2bn(raw + half_len, static_cast<int>(half_len), nullptr));
    if (!r || !s || ECDSA_SIG_set0(sig.get(), r.get(), s.get()) != 1) {
        return nullptr;
    }
    // Transfer BIGNUM ownership to ECDSA_SIG; release so the unique_ptrs won't free.
    r.release();
    s.release();
    return sig;
}

// ── Serialize ECDSA_SIG to DER bytes ─────────────────────────────────────────
std::vector<unsigned char> ecdsa_sig_to_der(const shared::ECDSASigPtr& sig) {
    const int der_len = i2d_ECDSA_SIG(sig.get(), nullptr);
    if (der_len <= 0) {
        return {};
    }
    std::vector<unsigned char> der(static_cast<std::size_t>(der_len));
    unsigned char* p = der.data();
    if (i2d_ECDSA_SIG(sig.get(), &p) != der_len) {
        return {};
    }
    return der;
}

// ── Choose EVP_MD based on the key's curve ───────────────────────────────────
const EVP_MD* evp_md_for_key(const shared::EVPKeyPtr& pkey) {
    // Use EVP_PKEY_get_bits() (OpenSSL 3.0+) to avoid deprecated EC_KEY APIs.
    // For EC keys, the returned bit-size matches the curve's field degree:
    //   P-256 → 256, P-384 → 384, P-521 → 521.
    if (EVP_PKEY_base_id(pkey.get()) == EVP_PKEY_EC) {
        const int bits = EVP_PKEY_get_bits(pkey.get());
        if (bits > 0 && bits <= 256) {
            return EVP_sha256();
        }
        if (bits <= 384) {
            return EVP_sha384();
        }
        return EVP_sha512();
    }
    return nullptr;
}

}  // namespace

// ── SignatureVerifier::verify ─────────────────────────────────────────────────

PoeStatus SignatureVerifier::verify(const CorimData& corim_data, std::string& cert_chain_pem_out,
                                    std::chrono::system_clock::time_point& max_cert_not_before,
                                    std::chrono::system_clock::time_point& min_cert_not_after) const {
    // ── 1. Require a non-empty certificate chain ─────────────────────────────
    if (corim_data.x5chain.empty()) {
        return PoeStatus::ERROR_CERT_CHAIN_INVALID;
    }

    // ── 2. Decode each DER certificate ───────────────────────────────────────
    std::vector<shared::X509Ptr> certs;
    certs.reserve(corim_data.x5chain.size());
    for (const auto& der : corim_data.x5chain) {
        auto cert = shared::parse_x509_der(der);
        if (!cert) {
            return PoeStatus::ERROR_CERT_CHAIN_INVALID;
        }
        certs.push_back(std::move(cert));
    }

    // ── 3. Validate chain order & signatures ─────────────────────────────────
    for (std::size_t i = 0; i + 1 < certs.size(); ++i) {
        const X509_NAME* issuer  = X509_get_issuer_name(certs[i].get());
        const X509_NAME* subject = X509_get_subject_name(certs[i + 1].get());
        if (X509_NAME_cmp(issuer, subject) != 0) {
            return PoeStatus::ERROR_CERT_CHAIN_INVALID;
        }
    }

    // ── 4. Verify against the terminal embedded certificate as the trust anchor ──
    std::span<const shared::X509Ptr> path_chain = certs;
    std::span<const shared::X509Ptr> trusted    = certs;
    if (certs.size() > 1U) {
        trusted = std::span<const shared::X509Ptr>(certs.data() + certs.size() - 1U, 1U);
    }

    shared::X509ChainVerificationOptions path_options = {
        .verification_time    = std::nullopt,
        .allow_partial_chain  = true,
        .validate_chain_edges = true,
    };

    shared::X509ChainVerificationResult path_result;
    try {
        path_result = shared::verify_x509_chain(path_chain, trusted, path_options);
    } catch (const shared::ChainVerificationError&) {
        return PoeStatus::ERROR_INTERNAL;
    }
    if (!path_result.valid) {
        return PoeStatus::ERROR_CERT_CHAIN_INVALID;
    }

    // ── 5. Extract the leaf certificate's public key ─────────────────────────
    shared::EVPKeyPtr pub_key(X509_get_pubkey(certs[0].get()));
    if (!pub_key) {
        return PoeStatus::ERROR_CERT_CHAIN_INVALID;
    }

    // Validate that the algId in the protected header matches the leaf certificate's key algorithm/curve.
    // We enforce ECDSA P-384 (alg-id = -35).
    if (corim_data.algId != -35) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }

    if (EVP_PKEY_base_id(pub_key.get()) != EVP_PKEY_EC || EVP_PKEY_get_bits(pub_key.get()) != 384) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }

    // ── 6. Convert COSE r||s signature to DER ────────────────────────────────
    std::size_t expected_coord_len = 0;
    if (EVP_PKEY_base_id(pub_key.get()) == EVP_PKEY_EC) {
        const int bits = EVP_PKEY_get_bits(pub_key.get());
        if (bits > 0 && bits <= 256) {
            expected_coord_len = 32;
        }  // P-256
        else if (bits <= 384) {
            expected_coord_len = 48;
        }  // P-384
        else {
            expected_coord_len = 66;
        }  // P-521
    }
    auto cose_sig = cose_ecdsa_to_der(corim_data.signature, expected_coord_len);
    if (!cose_sig) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }
    const auto der_sig = ecdsa_sig_to_der(cose_sig);
    if (der_sig.empty()) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }

    // ── 7. Verify the COSE Sig_Structure bytes with EVP_DigestVerify ──────────
    const EVP_MD* md = evp_md_for_key(pub_key);
    if (!md) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }

    shared::EVPMDCtxPtr md_ctx(EVP_MD_CTX_new());
    if (!md_ctx) {
        return PoeStatus::ERROR_INTERNAL;
    }

    if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, md, nullptr, pub_key.get()) != 1) {
        return PoeStatus::ERROR_INTERNAL;
    }

    const int verify_result = EVP_DigestVerify(md_ctx.get(), der_sig.data(), der_sig.size(),
                                               reinterpret_cast<const unsigned char*>(corim_data.sigStructure.data()),
                                               corim_data.sigStructure.size());

    if (verify_result == 0) {
        return PoeStatus::ERROR_SIGNATURE_INVALID;
    }
    if (verify_result < 0) {
        return PoeStatus::ERROR_INTERNAL;
    }

    // ── 7a. Extract cert validity dates & subject CN ──────────────────────────
    using TP   = std::chrono::system_clock::time_point;
    TP max_nbf = TP::min();
    TP min_naf = TP::max();

    for (const auto& cert : certs) {
        const ASN1_TIME* nbf_asn1 = X509_get0_notBefore(cert.get());
        const ASN1_TIME* naf_asn1 = X509_get0_notAfter(cert.get());

        TP cert_nbf = asn1_time_to_time_point(nbf_asn1);
        TP cert_naf = asn1_time_to_time_point(naf_asn1);

        if (cert_nbf == TP{} || cert_naf == TP{}) {
            return PoeStatus::ERROR_CERT_CHAIN_INVALID;
        }

        if (cert_nbf >= cert_naf) {
            return PoeStatus::ERROR_CERT_CHAIN_INVALID;
        }

        if (cert_nbf > max_nbf) {
            max_nbf = cert_nbf;
        }
        if (cert_naf < min_naf) {
            min_naf = cert_naf;
        }
    }

    if (max_nbf >= min_naf) {
        return PoeStatus::ERROR_CERT_CHAIN_INVALID;
    }

    max_cert_not_before = max_nbf;
    min_cert_not_after  = min_naf;

    // ── 8. Build PEM output (leaf first, root last) ───────────────────────────
    std::string pem;
    for (const auto& cert : certs) {
        const std::string cert_pem = shared::serialize_x509_pem(cert.get()).value_or(std::string{});
        if (cert_pem.empty()) {
            return PoeStatus::ERROR_INTERNAL;
        }
        pem += cert_pem;
    }
    cert_chain_pem_out = std::move(pem);

    return PoeStatus::OK;
}

}  // namespace intel::dcap::poe::eval_lib
