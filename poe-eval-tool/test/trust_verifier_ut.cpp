/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/trust_verifier.h"
#include "file_utils.h"
#include "temp_dir.h"
#include "utils.h"

#include <gtest/gtest.h>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <cctype>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using X509Ptr    = std::unique_ptr<X509, decltype(&X509_free)>;

EvpPkeyPtr generate_key() {
    EVP_PKEY* pkey = EVP_EC_gen("P-256");
    if (!pkey) {
        throw std::runtime_error("EVP_EC_gen failed");
    }
    return EvpPkeyPtr(pkey, EVP_PKEY_free);
}

void add_ext(X509* cert, int nid, const char* value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, nullptr, nullptr, 0);
    X509_EXTENSION* ext = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
    if (!ext) {
        throw std::runtime_error("X509V3_EXT_conf_nid failed");
    }
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
}

X509Ptr create_certificate(EVP_PKEY* subject_key, EVP_PKEY* issuer_key, const std::string& subject_cn,
                           const std::string& issuer_cn, int days_valid, bool is_ca = false) {
    X509* cert = X509_new();
    if (!cert) {
        throw std::runtime_error("X509_new failed");
    }
    X509Ptr cert_ptr(cert, X509_free);

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert), 3600 * 24 * days_valid);
    X509_set_pubkey(cert, subject_key);

    X509_NAME* subj_name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(subj_name, "CN", MBSTRING_UTF8,
                               reinterpret_cast<const unsigned char*>(subject_cn.c_str()), -1, -1, 0);

    if (issuer_key) {
        X509_NAME* iss_name = X509_NAME_new();
        X509_NAME_add_entry_by_txt(iss_name, "CN", MBSTRING_UTF8,
                                   reinterpret_cast<const unsigned char*>(issuer_cn.c_str()), -1, -1, 0);
        X509_set_issuer_name(cert, iss_name);
        X509_NAME_free(iss_name);
    } else {
        X509_set_issuer_name(cert, subj_name);
    }

    if (is_ca) {
        add_ext(cert, NID_basic_constraints, "critical,CA:TRUE");
        add_ext(cert, NID_key_usage, "critical,keyCertSign");
    }

    EVP_PKEY* signing_key = issuer_key ? issuer_key : subject_key;
    if (X509_sign(cert, signing_key, EVP_sha256()) == 0) {
        throw std::runtime_error("X509_sign failed");
    }

    return cert_ptr;
}

std::string cert_to_pem(X509* cert) {
    std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
    if (!bio || PEM_write_bio_X509(bio.get(), cert) != 1) {
        throw std::runtime_error("PEM_write_bio_X509 failed");
    }
    BUF_MEM* mem = nullptr;
    BIO_get_mem_ptr(bio.get(), &mem);
    if (!mem) {
        throw std::runtime_error("BIO_get_mem_ptr failed");
    }
    return std::string(mem->data, mem->length);
}

std::string get_fingerprint(X509* cert) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int md_len = 0;
    if (X509_digest(cert, EVP_sha256(), md, &md_len) != 1) {
        throw std::runtime_error("X509_digest failed");
    }
    return shared::bytes_to_hex(std::span<const std::byte>(reinterpret_cast<const std::byte*>(md), md_len));
}

class TrustVerifierUT : public ::testing::Test {
protected:
    test::TempDir tmp_dir;
};

}  // namespace

TEST_F(TrustVerifierUT, VerifyTrustAnchor_FingerprintMatch_Succeeds) {
    auto key        = generate_key();
    auto cert       = create_certificate(key.get(), nullptr, "TestCert", "TestCert", 10);
    std::string pem = cert_to_pem(cert.get());
    std::string fp  = get_fingerprint(cert.get());

    EXPECT_NO_THROW({ verify_trust_anchor(pem, fp, std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_MixedCaseFingerprintMatch_Succeeds) {
    auto key        = generate_key();
    auto cert       = create_certificate(key.get(), nullptr, "TestCert", "TestCert", 10);
    std::string pem = cert_to_pem(cert.get());
    std::string fp  = get_fingerprint(cert.get());
    // Alternate case per character (rather than lowercasing uniformly) so this
    // actually proves mixed-case input, not just all-lowercase input.
    for (std::size_t i = 0; i < fp.size(); ++i) {
        fp[i] = (i % 2 == 0) ? static_cast<char>(std::tolower(static_cast<unsigned char>(fp[i]))) : fp[i];
    }

    EXPECT_NO_THROW({ verify_trust_anchor(pem, fp, std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_FingerprintMismatch_Throws) {
    auto key        = generate_key();
    auto cert       = create_certificate(key.get(), nullptr, "TestCert", "TestCert", 10);
    std::string pem = cert_to_pem(cert.get());
    std::string fp  = "0000000000000000000000000000000000000000000000000000000000000000";

    EXPECT_THROW({ verify_trust_anchor(pem, fp, std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_EmptyChain_Throws) {
    EXPECT_THROW({ verify_trust_anchor("", "some_anchor", std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_ChainVerificationSuccess_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCA", "TestCA", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeaf", "TestCA", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());
    std::string ca_pem    = cert_to_pem(ca_cert.get());

    auto anchor_path = tmp_dir / "ca.pem";
    shared::write_file(anchor_path, ca_pem);

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, anchor_path.string(), std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_ChainVerificationExpired_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCA", "TestCA", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeaf", "TestCA", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());
    std::string ca_pem    = cert_to_pem(ca_cert.get());

    auto anchor_path = tmp_dir / "ca.pem";
    shared::write_file(anchor_path, ca_pem);

    // Use a verification time in the future (e.g. 15 days later) when the certs are expired
    std::time_t expired_time = std::time(nullptr) + (3600 * 24 * 15);

    try {
        verify_trust_anchor(pem_chain, anchor_path.string(), expired_time);
        FAIL() << "expected certificate path verification to fail";
    } catch (const std::runtime_error& error) {
        EXPECT_NE(std::string(error.what()).find("certificate has expired"), std::string::npos);
    }
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_InvalidAnchorPath_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCA", "TestCA", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeaf", "TestCA", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    EXPECT_THROW(
        { verify_trust_anchor(pem_chain, "/nonexistent/path/to/anchor.pem", std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchorPlainFilename_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCAPlain", "TestCAPlain", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafPlain", "TestCAPlain", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());
    std::string ca_pem    = cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_plain";
    std::filesystem::create_directories(ca_dir);

    auto anchor_path = ca_dir / "root-ca.pem";
    shared::write_file(anchor_path, ca_pem);

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchorMultipleCertFiles_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCAMulti", "TestCAMulti", 10, true);

    auto other_key  = generate_key();
    auto other_cert = create_certificate(other_key.get(), nullptr, "UnrelatedCA", "UnrelatedCA", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafMulti", "TestCAMulti", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_multi";
    std::filesystem::create_directories(ca_dir);

    shared::write_file(ca_dir / "root-ca.pem", cert_to_pem(ca_cert.get()));
    shared::write_file(ca_dir / "other-ca.pem", cert_to_pem(other_cert.get()));

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_EmptyDirectoryAnchor_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCAEmpty", "TestCAEmpty", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafEmpty", "TestCAEmpty", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_empty";
    std::filesystem::create_directories(ca_dir);

    EXPECT_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchorGarbageFile_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCAGarbage", "TestCAGarbage", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafGarbage", "TestCAGarbage", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_garbage";
    std::filesystem::create_directories(ca_dir);

    shared::write_file(ca_dir / "root-ca.pem", cert_to_pem(ca_cert.get()));
    shared::write_file(ca_dir / "README.txt", "this is not a certificate\n");

    EXPECT_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchorMultiCertFile_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCADual", "TestCADual", 10, true);

    auto other_key  = generate_key();
    auto other_cert = create_certificate(other_key.get(), nullptr, "UnrelatedCADual", "UnrelatedCADual", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafDual", "TestCADual", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_dual_cert_file";
    std::filesystem::create_directories(ca_dir);

    // A CAdir file must contain exactly one certificate.
    shared::write_file(ca_dir / "bundle.pem", cert_to_pem(ca_cert.get()) + cert_to_pem(other_cert.get()));

    EXPECT_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); }, std::runtime_error);
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_FileAnchorMultiCertFile_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCADual", "TestCADual", 10, true);

    auto other_key  = generate_key();
    auto other_cert = create_certificate(other_key.get(), nullptr, "UnrelatedCADual", "UnrelatedCADual", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafDual", "TestCADual", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_dual_cert_file";
    std::filesystem::create_directories(ca_dir);

    // OpenSSL's file loader accepts a bundle containing multiple certificates.
    shared::write_file(ca_dir / "bundle.pem", cert_to_pem(ca_cert.get()) + cert_to_pem(other_cert.get()));

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, (ca_dir / "bundle.pem").string(), std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchorIgnoresSubdirectory_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCASubdir", "TestCASubdir", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafSubdir", "TestCASubdir", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir_subdir";
    std::filesystem::create_directories(ca_dir);

    shared::write_file(ca_dir / "root-ca.pem", cert_to_pem(ca_cert.get()));
    // A nested subdirectory should be ignored, not treated as invalid content.
    std::filesystem::create_directories(ca_dir / "nested");

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); });
}

}  // namespace intel::dcap::poe::eval
