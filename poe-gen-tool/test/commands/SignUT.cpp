/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../ctx_test_helpers.h"
#include "../pem_test_helpers.h"
#include "../poe_tool_test_helpers.h"
#include "cli_types.h"
#include "cose_utils.h"
#include "sign.h"

#include <cbor.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <sstream>
#include <string>
#include <vector>

using namespace intel::dcap::poe::gen;
using namespace intel::dcap::poe::gen::test_helpers;

namespace {

// Write an encrypted PEM private key (AES-256-CBC, passphrase "topsecret").
void write_encrypted_privkey_pem(EVP_PKEY* pkey, const std::filesystem::path& path) {
    BioPtr bio{BIO_new_file(path.c_str(), "w")};
    if (!bio) throw std::runtime_error("BIO_new_file failed");
    const char* pass = "topsecret";
    if (PEM_write_bio_PrivateKey(bio.get(), pkey, EVP_aes_256_cbc(),
                                 reinterpret_cast<unsigned char*>(const_cast<char*>(pass)),
                                 static_cast<int>(std::string(pass).size()),
                                 nullptr, nullptr) != 1) {
        throw std::runtime_error("PEM_write_bio_PrivateKey (encrypted) failed");
    }
}

class SignTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    void SetUp() override    { tmpDir = make_tmp_dir("poe_sign_test"); }
    void TearDown() override { std::error_code ec; std::filesystem::remove_all(tmpDir, ec); }
};

}  // namespace

// ─── Happy paths ─────────────────────────────────────────────────────────────

TEST_F(SignTest, HappyPath_WritesValidSign1) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "poe.ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    const auto out_path = tmpDir / "poe.signed.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);
    ASSERT_TRUE(std::filesystem::exists(out_path));

    const auto sign1_bytes = read_all(out_path);
    cbor_load_result lr{};
    CborLoaded s1(cbor_load(sign1_bytes.data(), sign1_bytes.size(), &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_array(s1.get()));
    ASSERT_EQ(cbor_array_size(s1.get()), 4u);
    auto* arr = cbor_array_handle(s1.get());
    EXPECT_TRUE(cbor_isa_bytestring(arr[0]));
    ASSERT_TRUE(cbor_isa_map(arr[1]));
    EXPECT_TRUE(cbor_isa_bytestring(arr[2]));
    ASSERT_TRUE(cbor_isa_bytestring(arr[3]));
    EXPECT_EQ(cbor_bytestring_length(arr[3]), 96u);
}

TEST_F(SignTest, HappyPath_DefaultOutputPath) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "x.ctx.cbor";
    const auto key_path = tmpDir / "x.key";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(ctx_path.string() + ".signed.corim"));
}

TEST_F(SignTest, HappyPath_MultiCertX5chain_PreservedInOrder) {
    auto leaf  = make_ephemeral_cert();
    auto inter = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der, inter.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);

    const auto sign1_bytes = read_all(out_path);
    cbor_load_result lr{};
    CborLoaded s1(cbor_load(sign1_bytes.data(), sign1_bytes.size(), &lr));
    auto** chain = cbor_array_handle(
        cbor_map_handle(cbor_array_handle(s1.get())[1])[0].value);
    ASSERT_EQ(cbor_array_size(cbor_map_handle(cbor_array_handle(s1.get())[1])[0].value), 2u);
    const std::vector<uint8_t> c0(cbor_bytestring_handle(chain[0]),
                                  cbor_bytestring_handle(chain[0]) + cbor_bytestring_length(chain[0]));
    const std::vector<uint8_t> c1(cbor_bytestring_handle(chain[1]),
                                  cbor_bytestring_handle(chain[1]) + cbor_bytestring_length(chain[1]));
    EXPECT_EQ(c0, leaf.der);
    EXPECT_EQ(c1, inter.der);
}

TEST_F(SignTest, OverwritesExistingOutputSilently) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);
    write_all(out_path, {0xDE, 0xAD, 0xBE, 0xEF});

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);
    EXPECT_NE(read_all(out_path), (std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));
}

TEST_F(SignTest, OutputVerifiesAgainstLeafCert) {
    // The output produced by sign MUST verify with the standard verify helper
    // against the leaf certificate (end-to-end cross-check vs cat-sig flow).
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);

    // Parse output and extract sig (arr[3]). Verify against leaf.
    const auto sign1 = read_all(out_path);
    cbor_load_result lr{};
    CborLoaded s1(cbor_load(sign1.data(), sign1.size(), &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    auto* arr = cbor_array_handle(s1.get());
    const auto* sp = cbor_bytestring_handle(arr[3]);
    const std::vector<uint8_t> raw_sig(sp, sp + cbor_bytestring_length(arr[3]));
    const auto tbs = compute_tbs(kProt, kPay);
    EXPECT_TRUE(verify_ecdsa_es384_raw(leaf.der, tbs, raw_sig));
}

// ─── Negative paths — no output must be created on any failure ───────────────

TEST_F(SignTest, KeyDoesNotMatchLeaf_Rejected_NoOutput) {
    auto leaf       = make_ephemeral_cert();
    auto other_key  = make_ec_key("P-384");
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(other_key.get(), key_path);  // wrong key

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

TEST_F(SignTest, KeyIsEcP256_Rejected) {
    auto leaf = make_ephemeral_cert();
    auto p256 = make_ec_key("P-256");
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(p256.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(SignTest, KeyIsRsa_Rejected) {
    auto leaf = make_ephemeral_cert();
    PkeyPtr rsa{EVP_RSA_gen(2048)};
    ASSERT_TRUE(rsa);
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(rsa.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(SignTest, KeyIsEncrypted_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "k.pem";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_encrypted_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(SignTest, KeyFileMissing_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = (tmpDir / "nope.pem").string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(SignTest, KeyFileMalformed_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "garbage.pem";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_all(key_path, {'n', 'o', 't', ' ', 'p', 'e', 'm'});

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(SignTest, KeyFileGroupOrWorldReadable_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);
    std::filesystem::permissions(key_path,
                                 std::filesystem::perms::group_read,
                                 std::filesystem::perm_options::add);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

// NOTE: ctx envelope / x5chain validation negatives (NotCbor, FileMissing,
// MissingX5chain, X5chainEmpty, X5chainLeafNotValidDer) are covered by the
// shared helpers' contract in CatSigUT. Sign command shares the same
// load_ctx_envelope() + extract_x5chain() helpers and the same try/catch
// flow, so duplicating those scenarios here adds no signal. A dedicated
// CoseUtilsUT for helper-level coverage is tracked separately.

TEST_F(SignTest, X5chainDeferred_Rejected) {
    auto signer = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    write_all(ctx_path, build_ctx_x5chain_deferred(kProt, kPay));
    write_privkey_pem(signer.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

// ─── --x5chain: deferred / override behaviour ────────────────────────────────

TEST_F(SignTest, X5chainDeferred_SuppliedChain_Succeeds) {
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto key_path   = tmpDir / "signer.key";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    auto cb = write_chain_pem(chain_path);
    write_all(ctx_path, build_ctx_x5chain_deferred(kProt, kPay));
    write_privkey_pem(cb.leaf_key.get(), key_path);

    SignParams p;
    p.inputFile   = ctx_path.string();
    p.keyFile     = key_path.string();
    p.x5chainFile = chain_path.string();
    p.outFile     = out_path.string();
    ASSERT_EQ(run_sign(p), ExitCode::Success);
    ASSERT_TRUE(std::filesystem::exists(out_path));
    EXPECT_EQ(x5chain_count(read_all(out_path)), 2u);
}

TEST_F(SignTest, X5chainOverride_SameLeafDifferentChain_WarnsAndSucceeds) {
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto key_path   = tmpDir / "signer.key";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    auto cb = write_chain_pem(chain_path);
    // Embed only the leaf; supply leaf+root with the same leaf key.
    write_all(ctx_path, build_ctx(kProt, kPay, {cb.leaf_der}));
    write_privkey_pem(cb.leaf_key.get(), key_path);

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        SignParams p;
        p.inputFile   = ctx_path.string();
        p.keyFile     = key_path.string();
        p.x5chainFile = chain_path.string();
        p.outFile     = out_path.string();
        rc = run_sign(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(err.str().find("--x5chain differs from the chain embedded"),
              std::string::npos);
    ASSERT_TRUE(std::filesystem::exists(out_path));
    EXPECT_EQ(x5chain_count(read_all(out_path)), 2u);
}

TEST_F(SignTest, X5chainOverride_DifferentLeafKey_Rejected) {
    auto embedded = make_ephemeral_cert();
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto key_path   = tmpDir / "signer.key";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    write_chain_pem(chain_path);  // chain leaf has a different key than `embedded`
    write_all(ctx_path, build_ctx(kProt, kPay, {embedded.der}));
    write_privkey_pem(embedded.key.get(), key_path);

    SignParams p;
    p.inputFile   = ctx_path.string();
    p.keyFile     = key_path.string();
    p.x5chainFile = chain_path.string();
    p.outFile     = out_path.string();
    EXPECT_EQ(run_sign(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

// ─── Diagnostics / output paths ──────────────────────────────────────────────

TEST_F(SignTest, DebugLeafCn_WarnsAndSanitizesControlChars) {
    auto leaf = make_ephemeral_cert("[DEBUG] leaf\ninject");
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "out.corim").string();

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        rc = run_sign(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(err.str().find("Signing with a [DEBUG] identity"), std::string::npos);
    EXPECT_NE(err.str().find("leaf?inject"), std::string::npos);
    EXPECT_EQ(err.str().find('\n' + std::string("inject")), std::string::npos);
}

TEST_F(SignTest, UnwritableOutput_ReturnsOperational) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = (tmpDir / "no_such_dir" / "out.corim").string();
    EXPECT_EQ(run_sign(p), ExitCode::Operational);
}

TEST_F(SignTest, VerboseEmitsSummary) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto key_path = tmpDir / "signer.key";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_privkey_pem(leaf.key.get(), key_path);

    SignParams p;
    p.inputFile = ctx_path.string();
    p.keyFile   = key_path.string();
    p.outFile   = out_path.string();
    p.verbose   = true;

    std::ostringstream out;
    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));
        rc = run_sign(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_TRUE(out.str().empty());
    EXPECT_NE(err.str().find("Signed CoRIM"), std::string::npos);
    EXPECT_NE(err.str().find("self-verify"), std::string::npos);
}

// ─── sign — CLI parsing tests ────────────────────────────────────────────────

TEST(SignParseTest, Help_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "sign", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(SignParseTest, NoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign", "--signature-provider", "key:x.pem"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(SignParseTest, NoSignatureProvider_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(SignParseTest, AllArgs_Parsed) {
    auto r = runParse({"poe-gen-tool", "sign", "--signature-provider", "key:signer.key",
                       "--out", "out.corim", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,  Command::kSign);
    EXPECT_EQ(opts.fileName, "poe.ctx.cbor");
    EXPECT_EQ(opts.keyFile,  "signer.key");
    EXPECT_EQ(opts.outFile,  "out.corim");
}

TEST(SignParseTest, X5chainFlag_Parsed) {
    auto r = runParse({"poe-gen-tool", "sign", "--signature-provider", "key:signer.key",
                       "--x5chain", "chain.pem", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).x5chainFile, "chain.pem");
}

TEST(SignParseTest, OutShortFlag_Parsed) {
    auto r = runParse({"poe-gen-tool", "sign", "--signature-provider", "key:signer.key",
                       "-o", "out.corim", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command, Command::kSign);
    EXPECT_EQ(opts.keyFile, "signer.key");
    EXPECT_EQ(opts.outFile, "out.corim");
}

TEST(SignParseTest, ProviderShortFlag_Parsed) {
    auto r = runParse({"poe-gen-tool", "sign", "-s", "key:signer.key", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command, Command::kSign);
    EXPECT_EQ(opts.keyFile, "signer.key");
}

TEST(SignParseTest, ScriptProvider_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign",
                       "--signature-provider", "script:sign.sh", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(SignParseTest, UnknownProvider_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign",
                       "--signature-provider", "hsm:slot0", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(SignParseTest, EmptyKeyPath_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign",
                       "--signature-provider", "key:", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

// ─── subject_common_name ─────────────────────────────────────────────────────

TEST(SubjectCommonNameTest, DebugPrefix_Detected) {
    auto cert = make_ephemeral_cert("[DEBUG] PoE-Test-Cert");
    const auto cn = subject_common_name(cert.der);
    ASSERT_TRUE(cn.has_value());
    EXPECT_EQ(*cn, "[DEBUG] PoE-Test-Cert");
    EXPECT_EQ(cn->rfind("[DEBUG] ", 0), 0u);
}

TEST(SubjectCommonNameTest, ProductionName_NoDebugPrefix) {
    auto cert = make_ephemeral_cert("PoE-Prod-Cert");
    const auto cn = subject_common_name(cert.der);
    ASSERT_TRUE(cn.has_value());
    EXPECT_NE(cn->rfind("[DEBUG] ", 0), 0u);
}

TEST(SubjectCommonNameTest, NotACertificate_ReturnsNullopt) {
    const std::vector<uint8_t> garbage{0x00, 0x01, 0x02, 0x03};
    EXPECT_FALSE(subject_common_name(garbage).has_value());
}

TEST(SignParseTest, DuplicateSignatureProvider_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign",
                       "--signature-provider", "key:a.pem",
                       "--signature-provider", "key:b.pem", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(SignParseTest, DuplicateOut_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "sign",
                       "--signature-provider", "key:a.pem",
                       "--out", "a.corim", "--out", "b.corim", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
