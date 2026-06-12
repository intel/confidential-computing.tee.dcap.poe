/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cert_chain.h"
#include "pem_test_helpers.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>

namespace intel::tools::poe {

namespace {

namespace fs = std::filesystem;
namespace th = intel::tools::poe::test_helpers;

// Thin aliases over the shared PEM helpers, kept so this file's test bodies
// stay readable and short.
inline th::PkeyPtr gen_key(const char* curve) { return th::make_ec_key(curve); }
using th::make_cert;
using th::append_cert_pem;

class CertChainTest : public ::testing::Test {
protected:
    fs::path workDir;
    void SetUp() override { workDir = th::make_tmp_dir("poe_cc_ut"); }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(workDir, ec);
    }
};

}  // namespace

TEST_F(CertChainTest, SingleSelfSignedCert_LoadsOk) {
    auto key  = gen_key("P-384");
    auto cert = make_cert("solo", key.get(), "solo", nullptr);
    const auto path = workDir / "chain.pem";
    append_cert_pem(path, cert.get());

    const auto chain = load_cert_chain_pem(path.string());
    ASSERT_EQ(chain.der.size(), 1u);
    EXPECT_FALSE(chain.der[0].empty());
}

TEST_F(CertChainTest, TwoCertChain_LeafThenRoot_LoadsOk) {
    auto rootKey  = gen_key("P-384");
    auto leafKey  = gen_key("P-384");
    auto rootCert = make_cert("root", rootKey.get(), "root", nullptr);
    auto leafCert = make_cert("leaf", leafKey.get(), "root", rootKey.get());

    const auto path = workDir / "chain.pem";
    append_cert_pem(path, leafCert.get());
    append_cert_pem(path, rootCert.get());

    const auto chain = load_cert_chain_pem(path.string());
    EXPECT_EQ(chain.der.size(), 2u);
}

TEST_F(CertChainTest, ThreeCertChain_LeafIntermediateRoot_LoadsOk) {
    auto rootKey = gen_key("P-384");
    auto intKey  = gen_key("P-384");
    auto leafKey = gen_key("P-384");
    auto rootCert = make_cert("root", rootKey.get(), "root", nullptr);
    auto intCert  = make_cert("int",  intKey.get(),  "root", rootKey.get());
    auto leafCert = make_cert("leaf", leafKey.get(), "int",  intKey.get());

    const auto path = workDir / "chain.pem";
    append_cert_pem(path, leafCert.get());
    append_cert_pem(path, intCert.get());
    append_cert_pem(path, rootCert.get());

    const auto chain = load_cert_chain_pem(path.string());
    EXPECT_EQ(chain.der.size(), 3u);
}

TEST_F(CertChainTest, WrongOrder_RootThenLeaf_Throws) {
    auto rootKey  = gen_key("P-384");
    auto leafKey  = gen_key("P-384");
    auto rootCert = make_cert("root", rootKey.get(), "root", nullptr);
    auto leafCert = make_cert("leaf", leafKey.get(), "root", rootKey.get());

    const auto path = workDir / "chain.pem";
    append_cert_pem(path, rootCert.get());  // wrong order
    append_cert_pem(path, leafCert.get());

    try {
        load_cert_chain_pem(path.string());
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("not in leaf-to-root order"), std::string::npos)
            << msg;
        EXPECT_NE(msg.find("position 0"), std::string::npos) << msg;
        EXPECT_NE(msg.find("'" + path.string() + "'"), std::string::npos)
            << msg;
    }
}

TEST_F(CertChainTest, EmptyFile_Throws) {
    const auto path = workDir / "empty.pem";
    { std::ofstream out(path); }  // touch
    try {
        load_cert_chain_pem(path.string());
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("no certificates"), std::string::npos) << msg;
    }
}

TEST_F(CertChainTest, GarbageFile_Throws) {
    const auto path = workDir / "junk.pem";
    {
        std::ofstream out(path);
        out << "this is not a PEM\n";
    }
    try {
        load_cert_chain_pem(path.string());
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("no certificates"), std::string::npos) << msg;
    }
}

TEST_F(CertChainTest, NonP384LeafCurve_AssertThrows) {
    auto key  = gen_key("P-256");
    auto cert = make_cert("solo", key.get(), "solo", nullptr);
    const auto path = workDir / "p256.pem";
    append_cert_pem(path, cert.get());

    const auto chain = load_cert_chain_pem(path.string());
    try {
        assert_leaf_supports_es384(chain, path.string());
        FAIL() << "expected runtime_error";
    } catch (const std::runtime_error& e) {
        const std::string msg = e.what();
        EXPECT_NE(msg.find("P-384"), std::string::npos) << msg;
        // Accept either OpenSSL short name (prime256v1) or friendly (P-256).
        EXPECT_TRUE(msg.find("prime256v1") != std::string::npos ||
                    msg.find("P-256") != std::string::npos) << msg;
    }
}

TEST_F(CertChainTest, P384LeafCurve_AssertOk) {
    auto key  = gen_key("P-384");
    auto cert = make_cert("solo", key.get(), "solo", nullptr);
    const auto path = workDir / "p384.pem";
    append_cert_pem(path, cert.get());

    const auto chain = load_cert_chain_pem(path.string());
    EXPECT_NO_THROW(assert_leaf_supports_es384(chain, path.string()));
}

}  // namespace intel::tools::poe
