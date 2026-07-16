/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "../ctx_test_helpers.h"
#include "../pem_test_helpers.h"
#include "../poe_tool_test_helpers.h"
#include "cat_sig.h"
#include "cbor_helpers.h"
#include "cli_types.h"
#include "constants.h"
#include "cose_utils.h"
#include "key_loader.h"

#include <cbor.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

using namespace intel::dcap::poe::gen;
using namespace intel::dcap::poe::gen::test_helpers;

namespace {

// ─── Cert/key helpers ────────────────────────────────────────────────────────
// ECDSA P-384 raw r||s (96 bytes) over `tbs` using `pkey`.
std::vector<uint8_t> sign_raw_es384(EVP_PKEY* pkey, const std::vector<uint8_t>& tbs) {
    std::unique_ptr<EVP_MD_CTX, OsslDel<EVP_MD_CTX, EVP_MD_CTX_free>> ctx{EVP_MD_CTX_new()};
    EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha384(), nullptr, pkey);
    EVP_DigestSignUpdate(ctx.get(), tbs.data(), tbs.size());
    std::size_t sig_len = 0;
    EVP_DigestSignFinal(ctx.get(), nullptr, &sig_len);
    std::vector<uint8_t> der(sig_len);
    EVP_DigestSignFinal(ctx.get(), der.data(), &sig_len);
    der.resize(sig_len);

    const uint8_t* p = der.data();
    std::unique_ptr<ECDSA_SIG, OsslDel<ECDSA_SIG, ECDSA_SIG_free>> sig{
        d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()))};
    const BIGNUM* r;
    const BIGNUM* s;
    ECDSA_SIG_get0(sig.get(), &r, &s);
    std::vector<uint8_t> raw(96, 0);
    BN_bn2binpad(r, raw.data(),       48);
    BN_bn2binpad(s, raw.data() + 48,  48);
    return raw;
}

class CatSigTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    void SetUp() override    { tmpDir = make_tmp_dir("poe_cat_sig_test"); }
    void TearDown() override { std::error_code ec; std::filesystem::remove_all(tmpDir, ec); }
};

}  // namespace

// ─── Happy paths ─────────────────────────────────────────────────────────────

TEST_F(CatSigTest, HappyPath_RealEcdsa_WritesSign1) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "poe.ctx.cbor";
    const auto sig_path = tmpDir / "poe.sig.raw";
    const auto out_path = tmpDir / "poe.signed.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));

    const auto tbs = compute_tbs(kProt, kPay);
    write_all(sig_path, sign_raw_es384(leaf.key.get(), tbs));

    CatSigParams p;
    p.inputFile     = ctx_path.string();
    p.signatureFile = sig_path.string();
    p.outFile       = out_path.string();
    ASSERT_EQ(run_cat_sig(p), ExitCode::Success);
    ASSERT_TRUE(std::filesystem::exists(out_path));

    // Parse back the COSE_Sign1 and assert structure.
    const auto sign1_bytes = read_all(out_path);
    cbor_load_result lr{};
    CborLoaded s1(cbor_load(sign1_bytes.data(), sign1_bytes.size(), &lr));
    ASSERT_EQ(lr.error.code, CBOR_ERR_NONE);
    ASSERT_TRUE(cbor_isa_array(s1.get()));
    ASSERT_EQ(cbor_array_size(s1.get()), 4u);
    auto* arr = cbor_array_handle(s1.get());
    EXPECT_TRUE(cbor_isa_bytestring(arr[0]));   // protected_bstr
    ASSERT_TRUE(cbor_isa_map(arr[1]));          // unprotected
    EXPECT_TRUE(cbor_isa_bytestring(arr[2]));   // payload_bstr
    ASSERT_TRUE(cbor_isa_bytestring(arr[3]));   // raw signature
    EXPECT_EQ(cbor_bytestring_length(arr[3]), 96u);

    // Unprotected header MUST contain key 33 (x5chain) as an array.
    cbor_pair* up = cbor_map_handle(arr[1]);
    ASSERT_EQ(cbor_map_size(arr[1]), 1u);
    ASSERT_TRUE(cbor_isa_uint(up[0].key));
    EXPECT_EQ(cbor_get_int(up[0].key), 33u);
    EXPECT_TRUE(cbor_isa_array(up[0].value));
    EXPECT_EQ(cbor_array_size(up[0].value), 1u);
}

TEST_F(CatSigTest, HappyPath_DefaultOutputPath) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "x.ctx.cbor";
    const auto sig_path = tmpDir / "x.sig.raw";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile     = ctx_path.string();
    p.signatureFile = sig_path.string();
    ASSERT_EQ(run_cat_sig(p), ExitCode::Success);
    EXPECT_TRUE(std::filesystem::exists(ctx_path.string() + ".signed.corim"));
}

TEST_F(CatSigTest, HappyPath_MultiCertX5chain_PreservedInOrder) {
    // Two leaf-shaped DERs in chain; cat-sig must preserve order.
    auto leaf  = make_ephemeral_cert();
    auto inter = make_ephemeral_cert();  // any DER blob; verify still uses chain[0]=leaf
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der, inter.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile     = ctx_path.string();
    p.signatureFile = sig_path.string();
    p.outFile       = out_path.string();
    ASSERT_EQ(run_cat_sig(p), ExitCode::Success);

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

TEST_F(CatSigTest, OverwritesExistingOutputSilently) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));
    write_all(out_path, {0xDE, 0xAD, 0xBE, 0xEF});

    CatSigParams p;
    p.inputFile     = ctx_path.string();
    p.signatureFile = sig_path.string();
    p.outFile       = out_path.string();
    ASSERT_EQ(run_cat_sig(p), ExitCode::Success);
    EXPECT_NE(read_all(out_path), (std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));
}

// ─── Negative paths — no output must be created on any failure ───────────────

TEST_F(CatSigTest, TamperedSignature_Rejected_NoOutput) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    auto sig = sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay));
    sig[0] ^= 0xFF;
    write_all(sig_path, sig);

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string(); p.outFile = out_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Policy);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, TamperedPayload_Rejected_NoOutput) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";
    // Sign over kPay, then build ctx with a DIFFERENT payload.
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));
    const std::vector<uint8_t> tampered_pay = {0xA1, 0x01, 0x02};  // {1:2}
    write_all(ctx_path, build_ctx(kProt, tampered_pay, {leaf.der}));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string(); p.outFile = out_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Policy);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, SigWrongLength_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    // 50 zero bytes: not 96B raw and not parseable as DER (0x00 != 0x30 SEQUENCE).
    write_all(sig_path, std::vector<uint8_t>(50, 0));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(CatSigTest, DerSignature_Rejected_NoOutput) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.der";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));

    // A cryptographically valid DER ECDSA-Sig-Value, produced directly via
    // EVP_DigestSign (no raw conversion). Phase 2 accepts raw r||s only, so
    // cat-sig MUST reject this as an input error before any verification.
    const auto tbs = compute_tbs(kProt, kPay);
    std::unique_ptr<EVP_MD_CTX, OsslDel<EVP_MD_CTX, EVP_MD_CTX_free>> ctx{EVP_MD_CTX_new()};
    ASSERT_TRUE(ctx);
    ASSERT_EQ(EVP_DigestSignInit(ctx.get(), nullptr, EVP_sha384(), nullptr, leaf.key.get()), 1);
    ASSERT_EQ(EVP_DigestSignUpdate(ctx.get(), tbs.data(), tbs.size()), 1);
    std::size_t der_len = 0;
    ASSERT_EQ(EVP_DigestSignFinal(ctx.get(), nullptr, &der_len), 1);
    std::vector<uint8_t> der_sig(der_len);
    ASSERT_EQ(EVP_DigestSignFinal(ctx.get(), der_sig.data(), &der_len), 1);
    der_sig.resize(der_len);
    // Confirm the fixture really is a DER ECDSA-Sig-Value by parsing it, rather
    // than assuming a length that differs from raw r||s.
    const uint8_t* dp = der_sig.data();
    std::unique_ptr<ECDSA_SIG, OsslDel<ECDSA_SIG, ECDSA_SIG_free>> parsed{
        d2i_ECDSA_SIG(nullptr, &dp, static_cast<long>(der_sig.size()))};
    ASSERT_TRUE(parsed) << "test fixture must be a parseable DER ECDSA signature";
    write_all(sig_path, der_sig);

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = out_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, DerSignatureExactly96Bytes_Rejected_NoOutput) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.der96";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));

    // Hand-build a valid DER ECDSA-Sig-Value that is exactly 96 bytes (the same
    // size as raw r||s) to exercise the length-collision path: two 45-byte
    // positive integers (top bit clear, so no sign padding) encode as
    // 0x02 0x2d <45> each (47 bytes), plus a 2-byte SEQUENCE header = 96 bytes.
    std::vector<uint8_t> r_bytes(45, 0xAB), s_bytes(45, 0xCD);
    r_bytes[0] = 0x7F; s_bytes[0] = 0x7F;
    std::unique_ptr<ECDSA_SIG, OsslDel<ECDSA_SIG, ECDSA_SIG_free>> sig{ECDSA_SIG_new()};
    ASSERT_TRUE(sig);
    ASSERT_EQ(ECDSA_SIG_set0(sig.get(),
                             BN_bin2bn(r_bytes.data(), 45, nullptr),
                             BN_bin2bn(s_bytes.data(), 45, nullptr)), 1);
    const int der_len = i2d_ECDSA_SIG(sig.get(), nullptr);
    ASSERT_EQ(der_len, 96);
    std::vector<uint8_t> der96(static_cast<std::size_t>(der_len));
    uint8_t* dp = der96.data();
    ASSERT_EQ(i2d_ECDSA_SIG(sig.get(), &dp), der_len);
    write_all(sig_path, der96);

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = out_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

// The format gate must decide DER-vs-raw structurally, not by the leading byte:
// a 96-byte raw r||s whose first byte happens to be 0x30 (the SEQUENCE tag) is
// still raw and MUST be accepted, because it does not parse as a complete
// ECDSA-Sig-Value.
TEST_F(CatSigTest, RawSignatureStartingWith0x30_Accepted) {
    std::vector<uint8_t> raw(96, 0x30);  // 0x30 lead byte, not valid DER content
    const uint8_t* p = raw.data();
    std::unique_ptr<ECDSA_SIG, OsslDel<ECDSA_SIG, ECDSA_SIG_free>> parsed{
        d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(raw.size()))};
    ASSERT_FALSE(parsed && p == raw.data() + raw.size())
        << "fixture must NOT be a complete DER ECDSA signature";

    std::vector<uint8_t> result;
    ASSERT_NO_THROW(result = require_raw_es384_signature(raw));
    EXPECT_EQ(result, raw);
}

TEST_F(CatSigTest, KidMismatch_WarnsButSucceeds) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";

    std::vector<uint8_t> prot = {0xA2, 0x01, 0x38, 0x22, 0x04, 0x58, 0x30};
    prot.reserve(prot.size() + 48);
    prot.insert(prot.end(), 48, 0x00);
    write_all(ctx_path, build_ctx(prot, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(prot, kPay)));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        CatSigParams p;
        p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
        p.outFile   = out_path.string();
        rc = run_cat_sig(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(err.str().find("ctx kid does not match the shipping x5chain leaf"),
              std::string::npos);
    EXPECT_TRUE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, KidMatchesLeaf_NoWarn) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";

    // Freeze the kid the tool itself would auto-derive from the leaf, so the
    // re-derivation in cat-sig matches and emits no warning.
    const auto kid = compute_kid_from_cert_der(leaf.der, "leaf");
    ASSERT_EQ(kid.size(), 48u);
    std::vector<uint8_t> prot = {0xA2, 0x01, 0x38, 0x22, 0x04, 0x58, 0x30};
    prot.reserve(prot.size() + kid.size());
    prot.insert(prot.end(), kid.begin(), kid.end());
    write_all(ctx_path, build_ctx(prot, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(prot, kPay)));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        CatSigParams p;
        p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
        p.outFile   = out_path.string();
        rc = run_cat_sig(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_EQ(err.str().find("ctx kid does not match the shipping x5chain leaf"),
              std::string::npos);
    EXPECT_TRUE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, MissingX5chain_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    write_all(ctx_path, build_ctx(kProt, kPay, /*x5chain=*/{}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

TEST_F(CatSigTest, X5chainDeferred_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    write_all(ctx_path, build_ctx_x5chain_deferred(kProt, kPay));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(p.outFile));
}

// ─── --x5chain: deferred / override behaviour ────────────────────────────────

TEST_F(CatSigTest, X5chainDeferred_SuppliedChain_Succeeds) {
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto sig_path   = tmpDir / "sig.raw";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    auto cb = write_chain_pem(chain_path);
    write_all(ctx_path, build_ctx_x5chain_deferred(kProt, kPay));
    write_all(sig_path, sign_raw_es384(cb.leaf_key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.x5chainFile = chain_path.string();
    p.outFile     = out_path.string();
    ASSERT_EQ(run_cat_sig(p), ExitCode::Success);
    ASSERT_TRUE(std::filesystem::exists(out_path));
    EXPECT_EQ(x5chain_count(read_all(out_path)), 2u);
}

TEST_F(CatSigTest, X5chainOverride_SameLeafDifferentChain_WarnsAndSucceeds) {
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto sig_path   = tmpDir / "sig.raw";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    auto cb = write_chain_pem(chain_path);
    // Embed only the leaf; supply leaf+root with the same leaf key.
    write_all(ctx_path, build_ctx(kProt, kPay, {cb.leaf_der}));
    write_all(sig_path, sign_raw_es384(cb.leaf_key.get(), compute_tbs(kProt, kPay)));

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        CatSigParams p;
        p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
        p.x5chainFile = chain_path.string();
        p.outFile     = out_path.string();
        rc = run_cat_sig(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_NE(err.str().find("--x5chain differs from the chain embedded"),
              std::string::npos);
    ASSERT_TRUE(std::filesystem::exists(out_path));
    EXPECT_EQ(x5chain_count(read_all(out_path)), 2u);
}

TEST_F(CatSigTest, X5chainOverride_DifferentLeafKey_Rejected) {
    auto embedded = make_ephemeral_cert();
    const auto ctx_path   = tmpDir / "ctx.cbor";
    const auto sig_path   = tmpDir / "sig.raw";
    const auto chain_path = tmpDir / "chain.pem";
    const auto out_path   = tmpDir / "out.corim";
    write_chain_pem(chain_path);  // chain leaf has a different key than `embedded`
    write_all(ctx_path, build_ctx(kProt, kPay, {embedded.der}));
    write_all(sig_path, sign_raw_es384(embedded.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.x5chainFile = chain_path.string();
    p.outFile     = out_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
    EXPECT_FALSE(std::filesystem::exists(out_path));
}

TEST_F(CatSigTest, X5chainEmpty_Rejected) {
    auto leaf = make_ephemeral_cert();
    using namespace cbor_helpers;
    auto m = cbor_map(5);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(kPay));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(kProt));
    map_add(m.get(), cbor_u(constants::kCtxKeyX5Chain),       cbor_arr(0));  // empty array
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));
    const auto sig_path = tmpDir / "sig.raw";
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, X5chainNotArray_Rejected) {
    auto leaf = make_ephemeral_cert();
    using namespace cbor_helpers;
    auto m = cbor_map(5);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(kPay));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(kProt));
    map_add(m.get(), cbor_u(constants::kCtxKeyX5Chain),
            cbor_bstr(std::vector<uint8_t>{0x01}));  // bstr, not array, not deferred-tstr
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));
    const auto sig_path = tmpDir / "sig.raw";
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, X5chainLeafNotValidDer_Rejected) {
    using namespace cbor_helpers;
    auto m = cbor_map(5);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(kPay));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(kProt));
    auto chain = cbor_arr(1);
    arr_push(chain.get(), cbor_bstr(std::vector<uint8_t>{0xDE, 0xAD, 0xBE, 0xEF}));  // garbage
    map_add(m.get(), cbor_u(constants::kCtxKeyX5Chain), std::move(chain));
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));
    const auto sig_path = tmpDir / "sig.raw";
    write_all(sig_path, std::vector<uint8_t>(96, 0));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, X5chainLeafHasTrailingBytes_Rejected) {
    using namespace cbor_helpers;
    auto leaf = make_ephemeral_cert();
    std::vector<uint8_t> leaf_der_plus_junk = leaf.der;
    leaf_der_plus_junk.push_back(0x00);  // valid DER + trailing byte

    auto m = cbor_map(5);
    map_add(m.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(m.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(kPay));
    map_add(m.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(kProt));
    auto chain = cbor_arr(1);
    arr_push(chain.get(), cbor_bstr(leaf_der_plus_junk));
    map_add(m.get(), cbor_u(constants::kCtxKeyX5Chain), std::move(chain));
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, serialize(cbor_tag(constants::kPoeCtxTag, std::move(m))));
    const auto sig_path = tmpDir / "sig.raw";
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "x.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, CtxNotValidCbor_Rejected) {
    const auto ctx_path = tmpDir / "garbage.bin";
    const auto sig_path = tmpDir / "sig.raw";
    write_all(ctx_path, std::vector<uint8_t>{0xFF, 0xFF, 0xFF, 0xFF, 0xFF});
    write_all(sig_path, std::vector<uint8_t>(96, 0));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, CtxNotMap_Rejected) {
    using namespace cbor_helpers;
    auto a = cbor_arr(1);
    arr_push(a.get(), cbor_u(1));
    const auto ctx_path = tmpDir / "arr.cbor";
    write_all(ctx_path, serialize(std::move(a)));
    const auto sig_path = tmpDir / "sig.raw";
    write_all(sig_path, std::vector<uint8_t>(96, 0));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, CtxFileMissing_Rejected) {
    CatSigParams p;
    p.inputFile     = (tmpDir / "nope.cbor").string();
    p.signatureFile = (tmpDir / "nope.raw").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

TEST_F(CatSigTest, SignatureFileMissing_Rejected) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));

    CatSigParams p;
    p.inputFile     = ctx_path.string();
    p.signatureFile = (tmpDir / "missing.raw").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Input);
}

// ─── cat-sig — diagnostics / output paths ────────────────────────────────────

TEST_F(CatSigTest, VerboseEmitsSummary) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    const auto out_path = tmpDir / "out.corim";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = out_path.string(); p.verbose = true;

    std::ostringstream out;
    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));
        rc = run_cat_sig(p);
    }
    EXPECT_EQ(rc, ExitCode::Success);
    EXPECT_TRUE(out.str().empty());
    EXPECT_NE(err.str().find("Assembled signed CoRIM"), std::string::npos);
}

TEST_F(CatSigTest, UnwritableOutput_ReturnsOperational) {
    auto leaf = make_ephemeral_cert();
    const auto ctx_path = tmpDir / "ctx.cbor";
    const auto sig_path = tmpDir / "sig.raw";
    write_all(ctx_path, build_ctx(kProt, kPay, {leaf.der}));
    write_all(sig_path, sign_raw_es384(leaf.key.get(), compute_tbs(kProt, kPay)));

    CatSigParams p;
    p.inputFile = ctx_path.string(); p.signatureFile = sig_path.string();
    p.outFile   = (tmpDir / "no_such_dir" / "out.corim").string();
    EXPECT_EQ(run_cat_sig(p), ExitCode::Operational);
}

// ─── cat-sig — CLI parsing tests ─────────────────────────────────────────────

TEST(CatSigParseTest, Help_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "cat-sig", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(CatSigParseTest, NoInputFile_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "cat-sig", "--sig", "x.raw"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(CatSigParseTest, NoSig_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "cat-sig", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(CatSigParseTest, AllArgs_Parsed) {
    auto r = runParse({"poe-gen-tool", "cat-sig",
                       "--sig", "sig.raw", "--out", "out.corim", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,       Command::kCatSig);
    EXPECT_EQ(opts.fileName,      "poe.ctx.cbor");
    EXPECT_EQ(opts.signatureFile, "sig.raw");
    EXPECT_EQ(opts.outFile,       "out.corim");
}

TEST(CatSigParseTest, ShortFlags_Parsed) {
    auto r = runParse({"poe-gen-tool", "cat-sig",
                       "-s", "sig.raw", "-o", "out.corim", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command,       Command::kCatSig);
    EXPECT_EQ(opts.signatureFile, "sig.raw");
    EXPECT_EQ(opts.outFile,       "out.corim");
}

TEST(CatSigParseTest, X5chainFlag_Parsed) {
    auto r = runParse({"poe-gen-tool", "cat-sig", "--sig", "sig.raw",
                       "--x5chain", "chain.pem", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).x5chainFile, "chain.pem");
}

TEST(CatSigParseTest, DuplicateSig_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "cat-sig",
                       "--sig", "a.raw", "--sig", "b.raw", "poe.ctx.cbor"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}
