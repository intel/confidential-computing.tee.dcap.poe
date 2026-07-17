/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/trust_verifier.h"
#include "utils.h"

#include <gtest/gtest.h>

#include <openssl/bio.h>
#include <openssl/buffer.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <unistd.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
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
    return shared::bytes_to_hex(std::span<const std::byte>(reinterpret_cast<const std::byte*>(md), md_len), true);
}

class TrustVerifierUT : public ::testing::Test {
protected:
    std::filesystem::path tmp_dir;

    void SetUp() override {
        const auto* info = ::testing::UnitTest::GetInstance()->current_test_info();
        tmp_dir =
            std::filesystem::temp_directory_path() /
            ("poe_eval_tool_trust_verifier_ut_" + std::to_string(::getpid()) + "_" + (info ? info->name() : "test"));
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
    }

    void TearDown() override { std::filesystem::remove_all(tmp_dir); }

    std::filesystem::path path(const std::string& name) const { return tmp_dir / name; }
};

}  // namespace

TEST_F(TrustVerifierUT, VerifyTrustAnchor_FingerprintMatch_Succeeds) {
    auto key        = generate_key();
    auto cert       = create_certificate(key.get(), nullptr, "TestCert", "TestCert", 10);
    std::string pem = cert_to_pem(cert.get());
    std::string fp  = get_fingerprint(cert.get());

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

    auto anchor_path = path("ca.pem");
    std::ofstream out(anchor_path);
    out << ca_pem;
    out.close();

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, anchor_path.string(), std::time(nullptr)); });
}

TEST_F(TrustVerifierUT, VerifyTrustAnchor_ChainVerificationExpired_Throws) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCA", "TestCA", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeaf", "TestCA", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());
    std::string ca_pem    = cert_to_pem(ca_cert.get());

    auto anchor_path = path("ca.pem");
    std::ofstream out(anchor_path);
    out << ca_pem;
    out.close();

    // Use a verification time in the future (e.g. 15 days later) when the certs are expired
    std::time_t expired_time = std::time(nullptr) + (3600 * 24 * 15);

    EXPECT_THROW({ verify_trust_anchor(pem_chain, anchor_path.string(), expired_time); }, std::runtime_error);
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

TEST_F(TrustVerifierUT, VerifyTrustAnchor_DirectoryAnchor_Succeeds) {
    auto ca_key  = generate_key();
    auto ca_cert = create_certificate(ca_key.get(), nullptr, "TestCADir", "TestCADir", 10, true);

    auto leaf_key  = generate_key();
    auto leaf_cert = create_certificate(leaf_key.get(), ca_key.get(), "TestLeafDir", "TestCADir", 5);

    std::string pem_chain = cert_to_pem(leaf_cert.get()) + cert_to_pem(ca_cert.get());
    std::string ca_pem    = cert_to_pem(ca_cert.get());

    auto ca_dir = tmp_dir / "ca_dir";
    std::filesystem::create_directories(ca_dir);

    unsigned long hash = X509_subject_name_hash(ca_cert.get());
    char hash_buf[32];
    std::snprintf(hash_buf, sizeof(hash_buf), "%08lx", hash);

    auto anchor_path = ca_dir / (std::string(hash_buf) + ".0");
    std::ofstream out(anchor_path);
    out << ca_pem;
    out.close();

    EXPECT_NO_THROW({ verify_trust_anchor(pem_chain, ca_dir.string(), std::time(nullptr)); });
}

}  // namespace intel::dcap::poe::eval
