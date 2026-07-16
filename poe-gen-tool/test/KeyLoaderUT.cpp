/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "key_loader.h"
#include "pem_test_helpers.h"
#include "utility.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>

namespace intel::dcap::poe::gen {

namespace {

namespace fs  = std::filesystem;
namespace th  = intel::dcap::poe::gen::test_helpers;

class KeyLoaderTest : public ::testing::Test {
protected:
    fs::path workDir;
    void SetUp() override { workDir = th::make_tmp_dir("poe_keyloader_ut"); }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(workDir, ec);
    }
};

}  // namespace

TEST_F(KeyLoaderTest, PublicKeyPem_DerivesKidNoSignerName) {
    auto pkey = th::make_ec_key();
    const auto path = workDir / "pub.pem";
    th::write_pubkey_pem(pkey.get(), path);

    const auto info = derive_signer_info_from_pem(path.string());
    EXPECT_EQ(info.kid.size(), 48u);
    EXPECT_FALSE(info.signerName.has_value());
}

TEST_F(KeyLoaderTest, CertificatePemWithCn_DerivesKidAndCn) {
    auto pkey = th::make_ec_key();
    auto cert = th::make_cert(std::string("Acme Test Signer"), pkey.get());
    const auto path = workDir / "leaf.pem";
    th::write_cert_pem(cert.get(), path);

    const auto info = derive_signer_info_from_pem(path.string());
    EXPECT_EQ(info.kid.size(), 48u);
    ASSERT_TRUE(info.signerName.has_value());
    EXPECT_EQ(*info.signerName, "Acme Test Signer");
}

TEST_F(KeyLoaderTest, CertificatePemWithUtf8Cn_PreservesEncoding) {
    // Non-ASCII CN with Polish + French characters to confirm we go through
    // ASN1_STRING_to_UTF8 (not raw X509_NAME_get_text_by_NID, which can
    // mangle multi-byte encodings). String literal is split so the compiler
    // can't greedily eat following hex characters into a single escape.
    const std::string cn =
        "\xc5\x9a" "wi" "\xc4\x99" "tos" "\xc5\x82" "aw Soci" "\xc3\xa9" "t" "\xc3\xa9";
    auto pkey = th::make_ec_key();
    auto cert = th::make_cert(cn, pkey.get());
    const auto path = workDir / "utf8.pem";
    th::write_cert_pem(cert.get(), path);

    const auto info = derive_signer_info_from_pem(path.string());
    ASSERT_TRUE(info.signerName.has_value());
    EXPECT_EQ(*info.signerName, cn);
}

TEST_F(KeyLoaderTest, CertificatePemWithoutCn_HasNoSignerName) {
    auto pkey = th::make_ec_key();
    auto cert = th::make_cert(std::nullopt, pkey.get());
    const auto path = workDir / "leaf_no_cn.pem";
    th::write_cert_pem(cert.get(), path);

    const auto info = derive_signer_info_from_pem(path.string());
    EXPECT_EQ(info.kid.size(), 48u);
    EXPECT_FALSE(info.signerName.has_value());
}

TEST_F(KeyLoaderTest, CertAndExtractedPubkey_ProduceSameKid) {
    auto pkey = th::make_ec_key();
    auto cert = th::make_cert(std::string("X"), pkey.get());
    const auto pubPath  = workDir / "pub.pem";
    const auto certPath = workDir / "leaf.pem";
    th::write_pubkey_pem(pkey.get(), pubPath);
    th::write_cert_pem(cert.get(),   certPath);

    const auto fromPub  = derive_signer_info_from_pem(pubPath.string());
    const auto fromCert = derive_signer_info_from_pem(certPath.string());
    EXPECT_EQ(fromPub.kid, fromCert.kid);
}

TEST_F(KeyLoaderTest, MissingFile_ThrowsWithPath) {
    const auto path = (workDir / "does_not_exist.pem").string();
    try {
        derive_signer_info_from_pem(path);
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("[ERROR]"), std::string::npos) << msg;
        EXPECT_NE(msg.find("'" + path + "'"), std::string::npos) << msg;
    }
}

TEST_F(KeyLoaderTest, GarbageContent_ThrowsWithPath) {
    const auto path = workDir / "garbage.pem";
    {
        std::ofstream out(path);
        out << "this is not a PEM file at all\n";
    }
    try {
        derive_signer_info_from_pem(path.string());
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("[ERROR]"), std::string::npos) << msg;
        EXPECT_NE(msg.find("'" + path.string() + "'"), std::string::npos) << msg;
    }
}

namespace {

// A fixed P-384 private key plus its expected RFC 9679 COSE Key Thumbprint
// (SHA-384). The expected value was produced independently with a canonical
// CBOR encoder, so these tests pin the kid to the COSE Key Thumbprint rather
// than any SubjectPublicKeyInfo hash.
constexpr char kFixedP384PrivPem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIG2AgEAMBAGByqGSM49AgEGBSuBBAAiBIGeMIGbAgEBBDAZd7LnbLqUMf3JltPe\n"
    "p3TxcBDLzfuG2I+vcAfmym45ubJ4glWi9duBs886Y/4bK9WhZANiAAR1ZxHnVeFv\n"
    "vo+QxxTzhzM+XKlY0jOt8FMXc+dThlJteYyWJ7slB2H/WKyG4CD1yVsnorpBoEY4\n"
    "p6cuFDLk+L9ZzuyQfCLifBeAityk9vMSbp2eidMBLNsTmOo1w+KIW10=\n"
    "-----END PRIVATE KEY-----\n";

constexpr char kExpectedThumbprintHex[] =
    "f3bd7b3227bfa629bf628b66a2fa93f4121446a59f9a4a432b64c1fe95fbbce7"
    "ddbdfe6c842051f60fdc1e5635f77891";

th::PkeyPtr load_fixed_key() {
    th::BioPtr bio{BIO_new_mem_buf(kFixedP384PrivPem, -1)};
    th::PkeyPtr pkey{PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr)};
    if (!pkey) throw std::runtime_error("failed to parse fixed test key");
    return pkey;
}

}  // namespace

TEST_F(KeyLoaderTest, CoseKeyThumbprint_MatchesRfc9679Vector) {
    const auto pkey = load_fixed_key();
    const auto thumb = cose_key_thumbprint_sha384(pkey.get());
    EXPECT_EQ(bytes_to_hex(thumb, /*upper=*/false), kExpectedThumbprintHex);
}

TEST_F(KeyLoaderTest, KidFromCertDer_MatchesThumbprintVector) {
    const auto pkey = load_fixed_key();
    const auto cert = th::make_cert(std::nullopt, pkey.get());
    const auto der = th::cert_to_der(cert.get());
    const auto kid = compute_kid_from_cert_der(der, "fixed-cert");
    EXPECT_EQ(bytes_to_hex(kid, /*upper=*/false), kExpectedThumbprintHex);
}

}  // namespace intel::dcap::poe::gen
