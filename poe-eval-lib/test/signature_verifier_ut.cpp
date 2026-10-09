/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file signature_verifier_ut.cpp
 * @brief Unit tests for the SignatureVerifier internal class.
 *
 * All test data is generated in SetUp() using OpenSSL so no external files
 * or pre-computed hex blobs are required. A 2-cert baseline chain (leaf → root)
 * is used so that X509_verify_cert() can find the trust anchor; one regression
 * case also supplies an invalid intermediate.
 *
 * Covered scenarios:
 *   - Valid signature: verification succeeds and PEM chain is populated.
 *   - Tampered signature byte: returns ERROR_SIGNATURE_INVALID.
 *   - Empty x5chain: returns ERROR_CERT_CHAIN_INVALID.
 *   - Malformed DER certificate in chain: returns ERROR_CERT_CHAIN_INVALID.
 *   - Signature verified against wrong certificate: returns ERROR_SIGNATURE_INVALID.
 *   - Non-P-384 384-bit key: returns ERROR_SIGNATURE_INVALID for both ESP384 and ES384.
 *   - Invalid supplied intermediate signature: returns ERROR_CERT_CHAIN_INVALID.
 */

#include "signature_verifier.h"

#include <gtest/gtest.h>
#include <openssl/bio.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/rand.h>
#include <openssl/bn.h>

#include <cstdint>
#include <cstring>
#include <memory>
#include <vector>

using namespace intel::dcap::poe;
using namespace intel::dcap::poe::eval_lib;

// ─── OpenSSL RAII helpers ─────────────────────────────────────────────────────
using UniqueEVPKey   = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using UniqueX509     = std::unique_ptr<X509, decltype(&X509_free)>;
using UniqueBIO      = std::unique_ptr<BIO, decltype(&BIO_free_all)>;
using UniqueEVPMDCtx = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using UniqueBigNum   = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
using UniqueECDSASig = std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)>;

// ─── Fixture helpers ──────────────────────────────────────────────────────────
static UniqueEVPKey generate_p384_key() {
    UniqueEVPKey k(EVP_EC_gen("P-384"), &EVP_PKEY_free);
    return k;
}

static UniqueX509 make_self_signed_cert(EVP_PKEY* key, const char* cn, bool is_ca) {
    UniqueX509 cert(X509_new(), &X509_free);
    X509_set_version(cert.get(), 2);  // v3
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_get_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(cert.get()), 365 * 24 * 3600);
    X509_set_pubkey(cert.get(), key);

    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);  // self-signed

    if (is_ca) {
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert.get(), cert.get(), nullptr, nullptr, 0);
        X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, NID_basic_constraints, const_cast<char*>("CA:TRUE"));
        if (ext) {
            X509_add_ext(cert.get(), ext, -1);
            X509_EXTENSION_free(ext);
        }
    }

    X509_sign(cert.get(), key, EVP_sha384());
    return cert;
}

static UniqueX509 make_signed_cert(EVP_PKEY* subject_key, EVP_PKEY* issuer_key, X509* issuer_cert, const char* cn) {
    UniqueX509 cert(X509_new(), &X509_free);
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 2);
    X509_gmtime_adj(X509_get_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_get_notAfter(cert.get()), 365 * 24 * 3600);
    X509_set_pubkey(cert.get(), subject_key);

    X509_NAME* subject_name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(subject_name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(issuer_cert));

    X509_sign(cert.get(), issuer_key, EVP_sha384());
    return cert;
}

static std::vector<std::byte> cert_to_der(X509* cert) {
    int len = i2d_X509(cert, nullptr);
    if (len <= 0) return {};
    std::vector<std::byte> der(static_cast<std::size_t>(len));
    auto* p = reinterpret_cast<unsigned char*>(der.data());
    i2d_X509(cert, &p);
    return der;
}

// Build a raw COSE Sig_Structure for testing: just random bytes from a fixed payload.
static std::vector<std::byte> make_sig_structure(const std::vector<std::byte>& payload) {
    // Minimal Sig_Structure: combine payload bytes directly (OK for testing;
    // the real structure is built by cbor/CorimParser.h).
    return payload;
}

// Sign sigStructure with key, return r||s bytes (COSE format, each coord = 48 bytes for P-384).
static std::vector<uint8_t> sign_cose(EVP_PKEY* key, const std::vector<std::byte>& sig_structure) {
    UniqueEVPMDCtx md_ctx(EVP_MD_CTX_new(), &EVP_MD_CTX_free);
    EVP_DigestSignInit(md_ctx.get(), nullptr, EVP_sha384(), nullptr, key);
    EVP_DigestSignUpdate(md_ctx.get(), sig_structure.data(), sig_structure.size());

    std::size_t der_len = 0;
    EVP_DigestSignFinal(md_ctx.get(), nullptr, &der_len);
    std::vector<uint8_t> der_sig(der_len);
    EVP_DigestSignFinal(md_ctx.get(), der_sig.data(), &der_len);
    der_sig.resize(der_len);

    // Convert DER ECDSA sig → r||s (48 + 48 bytes for P-384)
    const unsigned char* p = der_sig.data();
    UniqueECDSASig sig(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_sig.size())), &ECDSA_SIG_free);
    if (!sig) return {};

    const BIGNUM* r = nullptr;
    const BIGNUM* s = nullptr;
    ECDSA_SIG_get0(sig.get(), &r, &s);

    static constexpr int COORD_LEN = 48;
    std::vector<uint8_t> cose(2 * COORD_LEN, 0);
    BN_bn2binpad(r, cose.data(), COORD_LEN);
    BN_bn2binpad(s, cose.data() + COORD_LEN, COORD_LEN);
    return cose;
}

// ─── Test fixture ─────────────────────────────────────────────────────────────

class SignatureVerifierTest : public ::testing::Test {
protected:
    SignatureVerifier verifier{};

    CorimData valid_corim_data{};
    CorimData tampered_sig_corim_data{};
    CorimData empty_chain_corim_data{};  // x5chain is empty
    CorimData malformed_cert_corim_data{};
    CorimData wrong_key_corim_data{};
    CorimData invalid_intermediate_corim_data{};

    void SetUp() override {
        // Generate root CA key + self-signed cert, and leaf key + cert signed by root.
        auto root_key  = generate_p384_key();
        auto leaf_key  = generate_p384_key();
        auto wrong_key = generate_p384_key();
        ASSERT_TRUE(root_key && leaf_key && wrong_key) << "EVP_EC_gen failed";

        auto root_cert  = make_self_signed_cert(root_key.get(), "Test Root CA", true);
        auto leaf_cert  = make_signed_cert(leaf_key.get(), root_key.get(), root_cert.get(), "Test Leaf");
        auto wrong_cert = make_self_signed_cert(wrong_key.get(), "Wrong CA", true);
        auto invalid_intermediate_cert =
            make_signed_cert(root_key.get(), wrong_key.get(), root_cert.get(), "Test Root CA");
        ASSERT_TRUE(root_cert && leaf_cert && wrong_cert && invalid_intermediate_cert);

        auto root_der                 = cert_to_der(root_cert.get());
        auto leaf_der                 = cert_to_der(leaf_cert.get());
        auto wrong_der                = cert_to_der(wrong_cert.get());
        auto invalid_intermediate_der = cert_to_der(invalid_intermediate_cert.get());
        ASSERT_FALSE(root_der.empty() || leaf_der.empty() || wrong_der.empty() || invalid_intermediate_der.empty());

        // Build a payload and Sig_Structure.
        const std::vector<std::byte> payload(64, std::byte{0xAB});
        auto sig_struct = make_sig_structure(payload);

        auto cose_signature = sign_cose(leaf_key.get(), sig_struct);
        ASSERT_EQ(cose_signature.size(), 96u);

        auto wrong_signature = sign_cose(wrong_key.get(), sig_struct);
        ASSERT_EQ(wrong_signature.size(), 96u);

        // ── valid CorimData ────────────────────────────────────────────────
        valid_corim_data.x5chain = {leaf_der, root_der};
        valid_corim_data.algId   = -51;
        valid_corim_data.sigStructure.assign(reinterpret_cast<const std::byte*>(sig_struct.data()),
                                             reinterpret_cast<const std::byte*>(sig_struct.data()) + sig_struct.size());
        valid_corim_data.signature.assign(reinterpret_cast<const std::byte*>(cose_signature.data()),
                                          reinterpret_cast<const std::byte*>(cose_signature.data()) +
                                              cose_signature.size());

        // The leaf is signed by the real root. This same-name intermediate
        // advertises the root key but was signed with the wrong private key.
        invalid_intermediate_corim_data         = valid_corim_data;
        invalid_intermediate_corim_data.x5chain = {leaf_der, invalid_intermediate_der, root_der};

        // ── tampered signature ─────────────────────────────────────────────
        tampered_sig_corim_data = valid_corim_data;
        tampered_sig_corim_data.signature[0] ^= std::byte{0xFF};

        // ── empty chain (default constructed — no certs) ───────────────────
        // emptyChainCorimData is default-constructed so x5chain is empty.

        // ── malformed cert (garbage DER) ─────────────────────────────────
        malformed_cert_corim_data            = valid_corim_data;
        malformed_cert_corim_data.x5chain[0] = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};

        // ── wrong key: sig made with wrongKey but chain has leafCert ──────
        wrong_key_corim_data = valid_corim_data;
        wrong_key_corim_data.signature.assign(reinterpret_cast<const std::byte*>(wrong_signature.data()),
                                              reinterpret_cast<const std::byte*>(wrong_signature.data()) +
                                                  wrong_signature.size());
    }
};

// ─── Tests ────────────────────────────────────────────────────────────────────

TEST_F(SignatureVerifierTest, EmptyX5ChainReturnsCertChainInvalid) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(empty_chain_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_CERT_CHAIN_INVALID);
}

TEST_F(SignatureVerifierTest, ValidESP384AlgorithmVerifiesAndPopulatesPem) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    ASSERT_EQ(verifier.verify(valid_corim_data, pem_out, max_cert_not_before, min_cert_not_after), PoeStatus::OK);
    EXPECT_FALSE(pem_out.empty());
    EXPECT_NE(pem_out.find("-----BEGIN CERTIFICATE-----"), std::string::npos);
    EXPECT_NE(max_cert_not_before, std::chrono::system_clock::time_point{});
    EXPECT_NE(min_cert_not_after, std::chrono::system_clock::time_point{});
}

TEST_F(SignatureVerifierTest, InvalidSuppliedIntermediateSignatureReturnsCertChainInvalid) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(invalid_intermediate_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_CERT_CHAIN_INVALID);
}

TEST_F(SignatureVerifierTest, ValidLegacyES384AlgorithmVerifiesAndPopulatesPem) {
    CorimData legacy_es384_corim_data = valid_corim_data;
    legacy_es384_corim_data.algId     = -35;
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    ASSERT_EQ(verifier.verify(legacy_es384_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::OK);
    EXPECT_FALSE(pem_out.empty());
    EXPECT_NE(pem_out.find("-----BEGIN CERTIFICATE-----"), std::string::npos);
    EXPECT_NE(max_cert_not_before, std::chrono::system_clock::time_point{});
    EXPECT_NE(min_cert_not_after, std::chrono::system_clock::time_point{});
}

TEST_F(SignatureVerifierTest, BrainpoolP384KeyReturnsSignatureInvalidForBothAlgorithms) {
    UniqueEVPKey brainpool_key(EVP_EC_gen("brainpoolP384r1"), &EVP_PKEY_free);
    ASSERT_TRUE(brainpool_key) << "EVP_EC_gen brainpoolP384r1 failed";
    ASSERT_EQ(EVP_PKEY_get_bits(brainpool_key.get()), 384);

    auto brainpool_cert = make_self_signed_cert(brainpool_key.get(), "Brainpool P-384 Leaf", true);
    ASSERT_TRUE(brainpool_cert);
    const auto brainpool_der = cert_to_der(brainpool_cert.get());
    ASSERT_FALSE(brainpool_der.empty());

    CorimData brainpool_corim_data = valid_corim_data;
    brainpool_corim_data.x5chain   = {brainpool_der};
    const auto signature           = sign_cose(brainpool_key.get(), brainpool_corim_data.sigStructure);
    ASSERT_EQ(signature.size(), 96u);
    brainpool_corim_data.signature.assign(reinterpret_cast<const std::byte*>(signature.data()),
                                          reinterpret_cast<const std::byte*>(signature.data()) + signature.size());

    for (const std::int32_t alg_id : {-51, -35}) {
        brainpool_corim_data.algId = alg_id;
        std::string pem_out;
        std::chrono::system_clock::time_point max_cert_not_before;
        std::chrono::system_clock::time_point min_cert_not_after;
        EXPECT_EQ(verifier.verify(brainpool_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
                  PoeStatus::ERROR_SIGNATURE_INVALID)
            << "algId=" << alg_id;
    }
}

TEST_F(SignatureVerifierTest, TamperedSignatureReturnsInvalid) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(tampered_sig_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_SIGNATURE_INVALID);
}

TEST_F(SignatureVerifierTest, MalformedCertInChainReturnsCertChainInvalid) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(malformed_cert_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_CERT_CHAIN_INVALID);
}

TEST_F(SignatureVerifierTest, WrongKeyReturnsSignatureInvalid) {
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(wrong_key_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_SIGNATURE_INVALID);
}

TEST_F(SignatureVerifierTest, MismatchedAlgorithmReturnsSignatureInvalid) {
    CorimData mismatched_alg_corim_data = valid_corim_data;
    mismatched_alg_corim_data.algId     = -7;  // different algorithm ID
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    EXPECT_EQ(verifier.verify(mismatched_alg_corim_data, pem_out, max_cert_not_before, min_cert_not_after),
              PoeStatus::ERROR_SIGNATURE_INVALID);
}

TEST_F(SignatureVerifierTest, ValidSingleCertChainVerifiesAndPopulatesPem) {
    CorimData single_cert_corim_data = valid_corim_data;
    single_cert_corim_data.x5chain   = {valid_corim_data.x5chain[0]};  // only the leaf certificate
    std::string pem_out;
    std::chrono::system_clock::time_point max_cert_not_before;
    std::chrono::system_clock::time_point min_cert_not_after;
    ASSERT_EQ(verifier.verify(single_cert_corim_data, pem_out, max_cert_not_before, min_cert_not_after), PoeStatus::OK);
    EXPECT_FALSE(pem_out.empty());
    EXPECT_NE(pem_out.find("-----BEGIN CERTIFICATE-----"), std::string::npos);
    EXPECT_NE(max_cert_not_before, std::chrono::system_clock::time_point{});
    EXPECT_NE(min_cert_not_after, std::chrono::system_clock::time_point{});
}
