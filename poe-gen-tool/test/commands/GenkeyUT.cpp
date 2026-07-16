/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../poe_tool_test_helpers.h"

#include "cert_chain.h"
#include "cose_utils.h"
#include "commands/genkey.h"

#include "openssl_utils.h"

#include <openssl/asn1.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <sys/stat.h>
#include <unistd.h>

#include <array>
#include <cstdio>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

using namespace intel::dcap::poe::gen;

namespace {

namespace fs = std::filesystem;
namespace shared = intel::dcap::poe::shared;

std::string cert_cn(X509* cert) {
    char buf[256] = {0};
    const int n = X509_NAME_get_text_by_NID(
        X509_get_subject_name(cert), NID_commonName, buf, sizeof(buf));
    return n > 0 ? std::string(buf, static_cast<std::size_t>(n)) : std::string{};
}

bool is_ext_critical(X509* cert, int nid) {
    const int idx = X509_get_ext_by_NID(cert, nid, -1);
    if (idx < 0) {
        ADD_FAILURE() << "Missing X509 extension nid=" << nid;
        return false;
    }
    return X509_EXTENSION_get_critical(X509_get_ext(cert, idx)) == 1;
}

X509Ptr parse_der_cert(const std::vector<std::uint8_t>& der) {
    const std::uint8_t* p = der.data();
    return X509Ptr{d2i_X509(nullptr, &p, static_cast<long>(der.size()))};
}

class GenkeyTest : public ::testing::Test {
protected:
    fs::path workDir;
    void SetUp() override {
        workDir = fs::temp_directory_path() /
                  ("poe_genkey_ut_" + std::to_string(::getpid()) + "_" +
                   std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        fs::create_directories(workDir);
    }
    void TearDown() override {
        std::error_code ec;
        fs::remove_all(workDir, ec);
    }

    GenkeyParams sample_params(const std::string& tag = "ok") const {
        GenkeyParams p;
        p.subject  = "Lab Signer";
        p.days     = 1;  // smallest positive validity keeps tests fast
        p.outKey   = (workDir / (tag + ".key")).string();
        p.outChain = (workDir / (tag + ".chain.pem")).string();
        return p;
    }
};

}  // namespace

// ── CLI parsing ──────────────────────────────────────────────────────────────

TEST(GenkeyParseTest, GenkeyHelp_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "genkey", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(GenkeyParseTest, GenkeyNoArgs_DefaultsLeftEmptyForDispatcher) {
    auto r = runParse({"poe-gen-tool", "genkey"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& o = std::get<ParsedOptions>(r);
    EXPECT_EQ(o.command, Command::kGenkey);
    EXPECT_TRUE(o.genkey.subject.empty());
    EXPECT_EQ(o.genkey.days, 0);
    EXPECT_TRUE(o.genkey.outKey.empty());
    EXPECT_TRUE(o.genkey.outChain.empty());
}

TEST(GenkeyParseTest, GenkeyAllFlags_PropagateToParsedOptions) {
    auto r = runParse({"poe-gen-tool", "genkey",
                       "--subject", "My Lab",
                       "--days",    "7",
                       "--out-key", "k.pem",
                       "--out-chain", "c.pem"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& o = std::get<ParsedOptions>(r);
    EXPECT_EQ(o.command, Command::kGenkey);
    EXPECT_EQ(o.genkey.subject,  "My Lab");
    EXPECT_EQ(o.genkey.days,     7);
    EXPECT_EQ(o.genkey.outKey,   "k.pem");
    EXPECT_EQ(o.genkey.outChain, "c.pem");
}

TEST(GenkeyParseTest, GenkeyInvalidDays_ReturnsUsageError) {
    auto r = runParse({"poe-gen-tool", "genkey", "--days", "not-a-number"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

// An explicit --days 0 must survive parsing as a real 0 (daysSet=true) so the
// dispatcher forwards it to run_genkey() for rejection, rather than mistaking
// it for "unset" and substituting the default.
TEST(GenkeyParseTest, GenkeyExplicitZeroDays_PropagatesAsSet) {
    auto r = runParse({"poe-gen-tool", "genkey", "--days", "0"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& o = std::get<ParsedOptions>(r);
    EXPECT_EQ(o.genkey.days, 0);
    EXPECT_TRUE(o.genkey.daysSet);
}

// ── run_genkey: input validation ─────────────────────────────────────────────

TEST_F(GenkeyTest, NonPositiveDays_ReturnsInputError) {
    auto p = sample_params();
    p.days = 0;
    EXPECT_EQ(run_genkey(p), ExitCode::Input);
    p.days = -3;
    EXPECT_EQ(run_genkey(p), ExitCode::Input);
}

TEST_F(GenkeyTest, EmptySubject_ReturnsInputError) {
    auto p = sample_params();
    p.subject.clear();
    EXPECT_EQ(run_genkey(p), ExitCode::Input);
}

TEST_F(GenkeyTest, UnwritableOutKey_ReturnsOperational) {
    auto p = sample_params("noperm");
    p.outKey = (workDir / "no-such-dir" / "k.pem").string();
    EXPECT_EQ(run_genkey(p), ExitCode::Operational);
    EXPECT_FALSE(fs::exists(p.outChain));
}

TEST_F(GenkeyTest, OutKeyEqualsOutChain_ReturnsInputError) {
    auto p = sample_params("same");
    p.outChain = p.outKey;
    EXPECT_EQ(run_genkey(p), ExitCode::Input);
    EXPECT_FALSE(fs::exists(p.outKey));
}

TEST_F(GenkeyTest, OutChainWriteFails_CleansUpLeafKey) {
    // outKey write succeeds, outChain write fails (parent dir missing).
    // The half-written leaf key must not be left behind.
    auto p = sample_params("halfwrite");
    p.outChain = (workDir / "no-such-dir" / "c.pem").string();
    EXPECT_EQ(run_genkey(p), ExitCode::Operational);
    EXPECT_FALSE(fs::exists(p.outKey));
    EXPECT_FALSE(fs::exists(p.outChain));
}

// ── run_genkey: end-to-end ───────────────────────────────────────────────────

TEST_F(GenkeyTest, HappyPath_WritesBothFilesAndChainIsLoadable) {
    const auto p = sample_params();
    ASSERT_EQ(run_genkey(p), ExitCode::Success);

    ASSERT_TRUE(fs::exists(p.outKey));
    ASSERT_TRUE(fs::exists(p.outChain));

    const auto chain = load_cert_chain_pem(p.outChain);
    ASSERT_EQ(chain.der.size(), 2u);
    assert_leaf_supports_es384(chain, p.outChain);

    // Leaf private key parses and is on P-384.
    auto pkey = load_ec_p384_private_key(p.outKey);
    EXPECT_NE(pkey.get(), nullptr);
}

TEST_F(GenkeyTest, Verbose_EmitsSummary) {
    auto p = sample_params("verbose");
    p.verbose = true;

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    EXPECT_TRUE(out.str().empty());
    EXPECT_NE(err.str().find("[INFO] genkey wrote debug ES384 chain"), std::string::npos);
}

TEST_F(GenkeyTest, NewKeyFile_HasMode0600) {
    const auto p = sample_params("perm");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    struct stat st{};
    ASSERT_EQ(::lstat(p.outKey.c_str(), &st), 0);
    constexpr mode_t kModeMask = 07777;
    constexpr mode_t kPrivateMode = 0600;
    EXPECT_EQ(st.st_mode & kModeMask, kPrivateMode);
}

TEST_F(GenkeyTest, ExistingLooseKeyFile_IsForcedTo0600) {
    auto p = sample_params("loose");
    {
        std::ofstream(p.outKey) << "stale";
    }
    ASSERT_EQ(::chmod(p.outKey.c_str(), 0644), 0);
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    struct stat st{};
    ASSERT_EQ(::lstat(p.outKey.c_str(), &st), 0);
    EXPECT_EQ(st.st_mode & 07777, mode_t{0600});
}

TEST_F(GenkeyTest, RootSubject_IsFixedDebugString) {
    const auto p = sample_params("rootcn");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto root = parse_der_cert(chain.der[1]);
    ASSERT_NE(root.get(), nullptr);
    EXPECT_EQ(cert_cn(root.get()), "[DEBUG] POE Test Root");
}

TEST_F(GenkeyTest, LeafSubject_IsDebugPrefixPlusUserSubject) {
    auto p = sample_params("leafcn");
    p.subject = "Lab Tester";
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto leaf = parse_der_cert(chain.der[0]);
    ASSERT_NE(leaf.get(), nullptr);
    EXPECT_EQ(cert_cn(leaf.get()), "[DEBUG] Lab Tester");
}

TEST_F(GenkeyTest, BasicConstraintsAndKeyUsage_AreCriticalAndCorrect) {
    const auto p = sample_params("exts");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto leaf = parse_der_cert(chain.der[0]);
    auto root = parse_der_cert(chain.der[1]);
    ASSERT_NE(leaf.get(), nullptr);
    ASSERT_NE(root.get(), nullptr);

    EXPECT_TRUE(is_ext_critical(leaf.get(), NID_basic_constraints));
    EXPECT_TRUE(is_ext_critical(leaf.get(), NID_key_usage));
    EXPECT_TRUE(is_ext_critical(root.get(), NID_basic_constraints));
    EXPECT_TRUE(is_ext_critical(root.get(), NID_key_usage));

    EXPECT_EQ(X509_get_extension_flags(leaf.get()) & EXFLAG_CA, 0u);
    EXPECT_NE(X509_get_extension_flags(root.get()) & EXFLAG_CA, 0u);

    const std::uint32_t leafKu = X509_get_key_usage(leaf.get());
    const std::uint32_t rootKu = X509_get_key_usage(root.get());
    EXPECT_EQ(leafKu, static_cast<std::uint32_t>(KU_DIGITAL_SIGNATURE));
    EXPECT_EQ(rootKu, static_cast<std::uint32_t>(KU_KEY_CERT_SIGN));
}

TEST_F(GenkeyTest, SkiAndAki_LinkLeafToRootViaSha384OfSpki) {
    const auto p = sample_params("ski");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto leaf = parse_der_cert(chain.der[0]);
    auto root = parse_der_cert(chain.der[1]);
    ASSERT_NE(leaf.get(), nullptr);
    ASSERT_NE(root.get(), nullptr);

    EvpPkeyPtr leaf_pub{X509_get_pubkey(leaf.get())};
    EvpPkeyPtr root_pub{X509_get_pubkey(root.get())};
    ASSERT_NE(leaf_pub.get(), nullptr);
    ASSERT_NE(root_pub.get(), nullptr);

    const auto expected_leaf_ski = shared::sha384_of_spki(leaf_pub.get());
    const auto expected_root_ski = shared::sha384_of_spki(root_pub.get());

    const ASN1_OCTET_STRING* leaf_ski = X509_get0_subject_key_id(leaf.get());
    const ASN1_OCTET_STRING* root_ski = X509_get0_subject_key_id(root.get());
    ASSERT_NE(leaf_ski, nullptr);
    ASSERT_NE(root_ski, nullptr);

    auto octet_to_vec = [](const ASN1_OCTET_STRING* os) {
        return std::vector<std::uint8_t>(
            ASN1_STRING_get0_data(os),
            ASN1_STRING_get0_data(os) +
                static_cast<std::size_t>(ASN1_STRING_length(os)));
    };
    EXPECT_EQ(octet_to_vec(leaf_ski), expected_leaf_ski);
    EXPECT_EQ(octet_to_vec(root_ski), expected_root_ski);

    const ASN1_OCTET_STRING* leaf_aki = X509_get0_authority_key_id(leaf.get());
    const ASN1_OCTET_STRING* root_aki = X509_get0_authority_key_id(root.get());
    ASSERT_NE(leaf_aki, nullptr);
    ASSERT_NE(root_aki, nullptr);
    EXPECT_EQ(octet_to_vec(leaf_aki), expected_root_ski);
    EXPECT_EQ(octet_to_vec(root_aki), expected_root_ski);  // self-AKI on the root
}

TEST_F(GenkeyTest, LeafIsSignedByRoot) {
    const auto p = sample_params("verify");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto leaf = parse_der_cert(chain.der[0]);
    auto root = parse_der_cert(chain.der[1]);
    ASSERT_NE(leaf.get(), nullptr);
    ASSERT_NE(root.get(), nullptr);
    EvpPkeyPtr root_pub{X509_get_pubkey(root.get())};
    ASSERT_NE(root_pub.get(), nullptr);
    EXPECT_EQ(X509_verify(leaf.get(), root_pub.get()), 1);
}

TEST_F(GenkeyTest, LeafKeyMatchesLeafCertPublicKey) {
    const auto p = sample_params("keymatch");
    ASSERT_EQ(run_genkey(p), ExitCode::Success);
    const auto chain = load_cert_chain_pem(p.outChain);
    auto leaf_pkey = load_ec_p384_private_key(p.outKey);
    // Reuse the sign command's binding helper to assert key/cert linkage.
    EXPECT_NO_THROW(assert_key_matches_cert(leaf_pkey.get(), chain.der[0]));
}

TEST(GenkeyParseTest, DuplicateDays_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "genkey", "--days", "30", "--days", "60"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
