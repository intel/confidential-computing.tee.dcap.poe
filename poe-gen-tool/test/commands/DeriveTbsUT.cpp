/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../ctx_test_helpers.h"
#include "../poe_tool_test_helpers.h"
#include "cbor_helpers.h"
#include "constants.h"
#include "cose_utils.h"
#include "derive_tbs.h"
#include "utility.h"

#include <cbor.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <openssl/x509.h>
#include <openssl/x509v3.h>

using namespace intel::dcap::poe::gen;
using intel::dcap::poe::gen::test_helpers::build_ctx;
using intel::dcap::poe::gen::test_helpers::build_ctx_x5chain_deferred;
using intel::dcap::poe::gen::test_helpers::cert_to_der;
using intel::dcap::poe::gen::test_helpers::kPay;
using intel::dcap::poe::gen::test_helpers::kProt;
using intel::dcap::poe::gen::test_helpers::make_cert;
using intel::dcap::poe::gen::test_helpers::make_ec_key;
using intel::dcap::poe::gen::test_helpers::make_ephemeral_cert;
using intel::dcap::poe::gen::test_helpers::read_all;
using intel::dcap::poe::gen::test_helpers::write_all;

namespace {

// Protected header {1: -35, 4: <kid>} (alg = ES384). Encodes the kid as
// 0x58 <len> = bstr(kid.size()), a single-byte length (kid.size() <= 255).
std::vector<uint8_t> prot_with_kid(const std::vector<uint8_t>& kid) {
    EXPECT_LE(kid.size(), 255u) << "prot_with_kid only supports kid lengths up to 255 bytes";
    std::vector<uint8_t> prot = {0xA2, 0x01, 0x38, 0x22, 0x04, 0x58,
                                 static_cast<uint8_t>(kid.size())};
    prot.reserve(prot.size() + kid.size());
    prot.insert(prot.end(), kid.begin(), kid.end());
    return prot;
}

class DeriveTbsTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;

    void SetUp() override {
        tmpDir = std::filesystem::temp_directory_path() /
                 ("poe_derive_tbs_test_" + std::to_string(::testing::UnitTest::GetInstance()
                                                              ->random_seed()) +
                  "_" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::filesystem::create_directories(tmpDir);
    }
    void TearDown() override {
        std::error_code ec{};
        std::filesystem::remove_all(tmpDir, ec);
    }
};

}  // namespace

// ─── compute_tbs(): pure function ────────────────────────────────────────────
//   Sig_Structure = ["Signature1", h'', h'', h'A0']
//   CBOR encoding:
//     0x84                       array(4)
//     0x6A "Signature1"          tstr(10)
//     0x40                       bstr(0)
//     0x40                       bstr(0)
//     0x41 0xA0                  bstr(1) = empty CBOR map
TEST(ComputeTbsTest, KnownVector_RFC9052_EmptyProtectedEmptyMapPayload) {
    const std::vector<uint8_t> empty_protected;
    const std::vector<uint8_t> empty_map_payload = {0xA0};

    const std::vector<uint8_t> expected = {
        0x84,
        0x6A, 'S','i','g','n','a','t','u','r','e','1',
        0x40,
        0x40,
        0x41, 0xA0,
    };

    EXPECT_EQ(compute_tbs(empty_protected, empty_map_payload), expected);
}

TEST(ComputeTbsTest, EmptyProtectedAndEmptyPayload) {
    const auto tbs = compute_tbs({}, {});
    // [ "Signature1", h'', h'', h'' ] = 0x84 0x6A "Signature1" 0x40 0x40 0x40
    const std::vector<uint8_t> expected = {
        0x84, 0x6A, 'S','i','g','n','a','t','u','r','e','1', 0x40, 0x40, 0x40,
    };
    EXPECT_EQ(tbs, expected);
}

TEST(ComputeTbsTest, LargePayload_RoundTripsThroughCborParser) {
    // 4 KB of payload pseudo-bytes (well below 20 MB cap, large enough to
    // exercise multi-byte length encoding in CBOR).
    std::vector<uint8_t> payload(4096);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<uint8_t>(i & 0xFF);
    }
    const std::vector<uint8_t> protected_bstr = {0xA1, 0x01, 0x38, 0x22};  // {1: -35}

    const auto tbs = compute_tbs(protected_bstr, payload);

    cbor_load_result lr{};
    CborLoaded loaded(cbor_load(tbs.data(), tbs.size(), &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_array(loaded.get()));
    ASSERT_EQ(cbor_array_size(loaded.get()), 4u);

    auto* arr = cbor_array_handle(loaded.get());
    ASSERT_TRUE(cbor_isa_string(arr[0]));
    ASSERT_TRUE(cbor_isa_bytestring(arr[1]));
    ASSERT_TRUE(cbor_isa_bytestring(arr[2]));
    ASSERT_TRUE(cbor_isa_bytestring(arr[3]));
    EXPECT_EQ(cbor_bytestring_length(arr[1]), protected_bstr.size());
    EXPECT_EQ(cbor_bytestring_length(arr[2]), 0u);
    EXPECT_EQ(cbor_bytestring_length(arr[3]), payload.size());
}

// ─── run_derive_tbs(): I/O wrapper ───────────────────────────────────────────

TEST_F(DeriveTbsTest, HappyPath_DefaultOutput) {
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0xA0};
    const auto ctx_path = tmpDir / "poe.ctx.cbor";
    write_all(ctx_path, build_ctx(prot, pay));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    ASSERT_EQ(run_derive_tbs(p), ExitCode::Success);

    const auto default_out = (tmpDir / "poe.tbs.cbor").string();
    ASSERT_TRUE(std::filesystem::exists(default_out));
    EXPECT_EQ(read_all(default_out), compute_tbs(prot, pay));
}

TEST_F(DeriveTbsTest, HappyPath_ExplicitOutput) {
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0x82, 0x01, 0x02};
    const auto ctx_path = tmpDir / "envelope.cbor";
    const auto out_path = tmpDir / "out.tbs";
    write_all(ctx_path, build_ctx(prot, pay));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_derive_tbs(p), ExitCode::Success);
    EXPECT_EQ(read_all(out_path), compute_tbs(prot, pay));
    // Default output path must NOT have been created.
    EXPECT_FALSE(std::filesystem::exists((tmpDir / "envelope.tbs.cbor").string()));
}

TEST_F(DeriveTbsTest, Verbose_EmitsSummary) {
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0xA0};
    const auto ctx_path = tmpDir / "poe.ctx.cbor";
    const auto out_path = tmpDir / "out.tbs";
    write_all(ctx_path, build_ctx(prot, pay));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    p.outFile   = out_path.string();
    p.verbose   = true;

    std::ostringstream out;
    std::ostringstream err;
    StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));

    ASSERT_EQ(run_derive_tbs(p), ExitCode::Success);
    EXPECT_TRUE(out.str().empty());
    EXPECT_NE(err.str().find("[INFO] Derived TBS"), std::string::npos);
}

TEST_F(DeriveTbsTest, X5ChainIgnored_DoesNotAffectTbs) {
    // derive-tbs reads only the payload/protected fields; x5chain is part
    // of the unprotected header and must NOT influence TBS bytes.
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0xA0};
    const std::vector<uint8_t> fake_der = {0x30, 0x03, 0x02, 0x01, 0x00};
    const auto ctx_path = tmpDir / "with_chain.cbor";
    write_all(ctx_path, build_ctx(prot, pay, {fake_der}));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    p.outFile   = (tmpDir / "out.tbs").string();
    ASSERT_EQ(run_derive_tbs(p), ExitCode::Success);
    EXPECT_EQ(read_all(p.outFile), compute_tbs(prot, pay));
}

TEST_F(DeriveTbsTest, OverwritesExistingOutputSilently) {
    const std::vector<uint8_t> prot = {0x40};   // bstr(0)
    const std::vector<uint8_t> pay  = {0xA0};
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto out_path = tmpDir / "out.tbs";
    write_all(ctx_path, build_ctx(prot, pay));
    write_all(out_path, std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF});

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_derive_tbs(p), ExitCode::Success);
    EXPECT_EQ(read_all(out_path), compute_tbs(prot, pay));
}

TEST_F(DeriveTbsTest, MissingProtected_Fails) {
    using namespace cbor_helpers;
    // Inner map omits the protected bstr (key 4) — a properly tagged envelope
    // must still fail at the bstr-extraction step.
    auto m = cbor_map(3);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(std::vector<uint8_t>{0xA0}));
    const auto ctx_path = tmpDir / "no_prot.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists((tmpDir / "no_prot.tbs.cbor").string()));
}

TEST_F(DeriveTbsTest, MissingPayload_Fails) {
    using namespace cbor_helpers;
    auto m = cbor_map(3);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(std::vector<uint8_t>{}));
    const auto ctx_path = tmpDir / "no_payload.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, ProtectedWrongType_Fails) {
    using namespace cbor_helpers;
    // Key 4 must be a bstr; here it's a uint — must be rejected rather than
    // silently mis-encoded.
    auto m = cbor_map(4);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(std::vector<uint8_t>{0xA0}));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_u(42));
    const auto ctx_path = tmpDir / "wrong_type.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, NotCbor_Fails) {
    const auto ctx_path = tmpDir / "garbage.cbor";
    write_all(ctx_path, std::vector<uint8_t>{0xFF, 0xFF, 0xFF, 0xFF, 0xFF});

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, NotATag_Fails) {
    // Untagged inner map (no #6.kPoeCtxTag wrapper) — outer-tag check rejects.
    using namespace cbor_helpers;
    auto m = cbor_map(4);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(std::vector<uint8_t>{0xA0}));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(std::vector<uint8_t>{}));
    const auto ctx_path = tmpDir / "no_tag.cbor";
    write_all(ctx_path, serialize(std::move(m)));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, WrongOuterTag_Fails) {
    // Inner map is well-formed, but it's wrapped in an unrelated CBOR tag.
    using namespace cbor_helpers;
    auto m = cbor_map(4);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(std::vector<uint8_t>{0xA0}));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(std::vector<uint8_t>{}));
    const auto ctx_path = tmpDir / "wrong_tag.cbor";
    write_all(ctx_path, serialize(cbor_tag(/*foreign tag*/ 42, std::move(m))));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, UnsupportedSyntaxVersion_Fails) {
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0xA0};
    const auto ctx_path = tmpDir / "future_syntax.cbor";
    // Producer tagged a future syntax version that this build does not accept.
    write_all(ctx_path, build_ctx(prot, pay, /*x5chain=*/{}, /*syntax_ver=*/2));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

TEST_F(DeriveTbsTest, ProducerToolVersionMismatch_StillAccepted) {
    // tool-version is informational; only ctx-syntax-version is gated.
    const std::vector<uint8_t> prot = {0xA1, 0x01, 0x38, 0x22};
    const std::vector<uint8_t> pay  = {0xA0};
    const auto ctx_path = tmpDir / "older_tool.cbor";
    write_all(ctx_path, build_ctx(prot, pay, {}, constants::kCtxSyntaxVersion,
                                  std::string_view{"0.1.0-legacy"}));

    DeriveTbsParams p;
    p.inputFile = ctx_path.string();
    p.outFile   = (tmpDir / "out.tbs").string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Success);
}

TEST_F(DeriveTbsTest, InputFileMissing_Fails) {
    DeriveTbsParams p;
    p.inputFile = (tmpDir / "nonexistent.cbor").string();
    EXPECT_EQ(run_derive_tbs(p), ExitCode::Input);
}

// ─── derive-tbs — signing-key locator (stderr on success) ────────────────────

TEST_F(DeriveTbsTest, Locator_EmbeddedChain_EmitsKidAndCn) {
    auto leaf = make_ephemeral_cert("PoE-Locator-Leaf");
    const std::vector<uint8_t> kid(48, 0xAB);
    const auto prot = prot_with_kid(kid);
    const auto ctx_path = tmpDir / "embedded.cbor";
    write_all(ctx_path, build_ctx(prot, kPay, {leaf.der}));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        DeriveTbsParams p;
        p.inputFile = ctx_path.string();
        p.outFile   = (tmpDir / "out.tbs").string();
        rc = run_derive_tbs(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    const std::string out = err.str();
    EXPECT_NE(out.find("signing-key locator:"), std::string::npos);
    EXPECT_NE(out.find("kid=" + bytes_to_hex(kid, /*upper=*/false)), std::string::npos);
    EXPECT_NE(out.find("leaf-cn=\"PoE-Locator-Leaf\""), std::string::npos);
    // make_ephemeral_cert carries no SubjectKeyIdentifier extension.
    EXPECT_EQ(out.find("leaf-ski="), std::string::npos);
    EXPECT_EQ(out.find("x5chain-deferred"), std::string::npos);
}

TEST_F(DeriveTbsTest, Locator_EmbeddedChainWithSki_EmitsSki) {
    auto key  = make_ec_key();
    auto cert = make_cert("PoE-Ski-Leaf", key.get(), std::nullopt, nullptr, /*with_ski=*/true);
    const auto der = cert_to_der(cert.get());

    const ASN1_OCTET_STRING* ski = X509_get0_subject_key_id(cert.get());
    ASSERT_NE(ski, nullptr);
    const uint8_t* ski_data = ASN1_STRING_get0_data(ski);
    const auto ski_len = static_cast<std::size_t>(ASN1_STRING_length(ski));
    const std::string expected_ski =
        bytes_to_hex(std::vector<uint8_t>(ski_data, ski_data + ski_len), /*upper=*/false);

    const std::vector<uint8_t> kid(48, 0xCD);
    const auto prot = prot_with_kid(kid);
    const auto ctx_path = tmpDir / "embedded_ski.cbor";
    write_all(ctx_path, build_ctx(prot, kPay, {der}));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        DeriveTbsParams p;
        p.inputFile = ctx_path.string();
        p.outFile   = (tmpDir / "out.tbs").string();
        rc = run_derive_tbs(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    const std::string out = err.str();
    EXPECT_NE(out.find("leaf-cn=\"PoE-Ski-Leaf\""), std::string::npos);
    EXPECT_NE(out.find("leaf-ski=" + expected_ski), std::string::npos);
}

TEST_F(DeriveTbsTest, Locator_Deferred_EmitsSupplyChainReminder) {
    const std::vector<uint8_t> kid(48, 0xEF);
    const auto prot = prot_with_kid(kid);
    const auto ctx_path = tmpDir / "deferred.cbor";
    write_all(ctx_path, build_ctx_x5chain_deferred(prot, kPay));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        DeriveTbsParams p;
        p.inputFile = ctx_path.string();
        p.outFile   = (tmpDir / "out.tbs").string();
        rc = run_derive_tbs(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    const std::string out = err.str();
    EXPECT_NE(out.find("kid=" + bytes_to_hex(kid, /*upper=*/false)), std::string::npos);
    EXPECT_NE(out.find("x5chain-deferred"), std::string::npos);
    EXPECT_NE(out.find("cat-sig --x5chain"), std::string::npos);
    EXPECT_EQ(out.find("leaf-cn="), std::string::npos);
}

TEST_F(DeriveTbsTest, Locator_NoKidInProtectedHeader_EmitsNone) {
    // kProt encodes {1: -35} only — no kid (label 4) is frozen.
    const auto ctx_path = tmpDir / "no_kid.cbor";
    write_all(ctx_path, build_ctx_x5chain_deferred(kProt, kPay));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        DeriveTbsParams p;
        p.inputFile = ctx_path.string();
        p.outFile   = (tmpDir / "out.tbs").string();
        rc = run_derive_tbs(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(err.str().find("kid=(none)"), std::string::npos);
}

// ─── derive-tbs — CLI parsing tests ──────────────────────────────────────────

TEST(DeriveTbsParseTest, Help_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "derive-tbs", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(DeriveTbsParseTest, NoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "derive-tbs"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(DeriveTbsParseTest, InputFileOnly_DefaultOutEmpty) {
    auto r = runParse({"poe-gen-tool", "derive-tbs", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,  Command::kDeriveTbs);
    EXPECT_EQ(opts.fileName, "poe.ctx.cbor");
    EXPECT_TRUE(opts.outFile.empty());
}

TEST(DeriveTbsParseTest, InputFileWithExplicitOut_Parsed) {
    auto r = runParse({"poe-gen-tool", "derive-tbs",
                       "--out", "custom.tbs", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,  Command::kDeriveTbs);
    EXPECT_EQ(opts.fileName, "poe.ctx.cbor");
    EXPECT_EQ(opts.outFile,  "custom.tbs");
}

TEST(DeriveTbsParseTest, DuplicateOut_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "derive-tbs",
                       "--out", "a.tbs", "--out", "b.tbs", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
