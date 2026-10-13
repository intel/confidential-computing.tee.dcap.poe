/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ctx_test_helpers.h"
#include "exit_codes.h"
#include "pem_test_helpers.h"
#include "poe_tool_test_helpers.h"
#include "commands/corim_builder.h"
#include "commands/print.h"
#include "cbor_helpers.h"
#include "cose_utils.h"
#include "file_utils.h"
#include "temp_dir.h"
#include "test_data_loader.h"
#include "utils.h"
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <cstdint>
#include <filesystem>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {
using nlohmann::json;

namespace {

// Capture everything written to std::cout for the lifetime of the guard.
struct CoutCapture {
    std::ostringstream oss;
    std::streambuf*    old;
    CoutCapture() : old(std::cout.rdbuf(oss.rdbuf())) {}
    ~CoutCapture() { std::cout.rdbuf(old); }
    std::string str() const { return oss.str(); }
};

// 16-byte legacy PIID with a recognisable byte pattern.
const std::vector<uint8_t> kPiid = {
    0xE7, 0x42, 0x7F, 0x98, 0xF0, 0xB4, 0xCB, 0x00,
    0x16, 0x0B, 0xF0, 0x1C, 0x86, 0x22, 0xD0, 0xC7};
const std::string kPiidHexUpper       = "E7427F98F0B4CB00160BF01C8622D0C7";
const std::string kPcmDeviceIdHexUpper = "AABBCCDDEEFF00112233445566778899";
const std::string kPcmIssueDate        = "2026-02-28T12:34:56Z";
const std::string kPcmNextUpdate       = "2026-03-01T00:00:00Z";
const std::string kPcmLeafSubject      = "CN = PCM Leaf, O = PCM Test Org, OU = PCM Leaf Unit";
const std::string kPcmRootSubject      = "CN = PCM Root, O = PCM Test Org, OU = PCM Root Unit";
const std::string kOwner               = "Acme Platform Owner";
const std::string kSigner              = "Intel Signer";
const std::string kRefreshUri          = "https://example.intel.com/refresh";

std::vector<uint8_t> make_protected_bytes(const std::string& signer = kSigner) {
    std::vector<uint8_t> kid(48, 0xAB);
    return cbor_helpers::serialize(
        build_protected_header_map(kid, signer, kRefreshUri));
}

std::vector<uint8_t> make_payload_bytes() {
    return cbor_helpers::serialize(
        build_tagged_corim(/*issue=*/1700000000, /*exp=*/1800000000, kPiid, kOwner));
}

class PrintTest : public ::testing::Test {
protected:
    test::TempDir tmpDir;

    std::filesystem::path write_json(const std::string& name, const std::string& body) {
        const auto p = tmpDir / name;
        shared::write_file(p, body);
        return p;
    }
    std::filesystem::path write_bytes(const std::string& name, const std::vector<uint8_t>& b) {
        const auto p = tmpDir / name;
        test_helpers::write_all(p, b);
        return p;
    }
};

void expect_print_input_error_contains(const PrintParams& params,
                                       const std::string& expected_error_fragment) {
    std::ostringstream out;
    std::ostringstream err;
    ExitCode rc;

    {
        StreamRestoreGuard guard(std::cout.rdbuf(out.rdbuf()), std::cerr.rdbuf(err.rdbuf()));
        rc = run_print(params);
    }

    EXPECT_EQ(rc, ExitCode::Input);
    EXPECT_NE(err.str().find(expected_error_fragment), std::string::npos) << err.str();
}

}  // namespace

// ─── identifiers ─────────────────────────────────────────────────────────────

TEST_F(PrintTest, Identifiers_Autodetect_PrettyOutput) {
    const auto p = write_json("ids.json",
        R"({"syntaxVersion":1,"platformInstanceId":")" + kPiidHexUpper + R"("})");
    PrintParams pp;
    pp.inputFile = p.string();

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto out = cap.str();
    EXPECT_NE(out.find("kind: identifiers"), std::string::npos);
    EXPECT_NE(out.find(kPiidHexUpper), std::string::npos);
}

TEST_F(PrintTest, Identifiers_LowercaseInput_RendersUppercasePiid) {
    const auto p = write_json("ids.json",
        R"({"platformInstanceId":"e7427f98f0b4cb00160bf01c8622d0c7"})");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("kind"), "identifiers");
    EXPECT_EQ(j.at("platformInstanceId"), kPiidHexUpper);
}

TEST_F(PrintTest, Identifiers_MissingPiid_ReturnsInput) {
    const auto p = write_json("ids.json", R"({"syntaxVersion":1})");
    PrintParams pp;
    pp.inputFile = p.string();
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

TEST_F(PrintTest, Identifiers_MalformedPiid_ReturnsInputAndIncludesPath) {
    const auto p = write_json("ids.json", R"({"platformInstanceId":"not-a-piid"})");
    PrintParams pp;
    pp.inputFile = p.string();

    std::ostringstream err;
    ExitCode rc;
    {
        StreamRestoreGuard guard(std::cout.rdbuf(), std::cerr.rdbuf(err.rdbuf()));
        rc = run_print(pp);
    }
    EXPECT_EQ(rc, ExitCode::Input);
    EXPECT_NE(err.str().find("platformInstanceId"), std::string::npos);
    EXPECT_NE(err.str().find(p.string()), std::string::npos);
}

TEST_F(PrintTest, Identifiers_DeviceIdsSurfaced) {
    const auto p = write_json("ids.json",
        R"({"platformInstanceId":")" + kPiidHexUpper +
        R"(","deviceIds":["aabbccddeeff00112233445566778899"]})");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    ASSERT_TRUE(j.contains("deviceIds"));
    EXPECT_EQ(j.at("deviceIds").at(0), "AABBCCDDEEFF00112233445566778899");
}

// ─── pcm ─────────────────────────────────────────────────────────────────────

TEST_F(PrintTest, Pcm_Autodetect_UsesParserFields) {
    const auto p = test::copy_test_data("pcm/valid.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("kind"), "pcm");

    const auto& payload = j.at("payload");
    EXPECT_EQ(payload.at("id"), "PCM");
    EXPECT_EQ(payload.at("version"), 1);
    EXPECT_EQ(payload.at("issueDate"), kPcmIssueDate);
    EXPECT_EQ(payload.at("nextUpdate"), kPcmNextUpdate);
    EXPECT_EQ(payload.at("platformInstanceId"), kPiidHexUpper);
    EXPECT_EQ(payload.at("deviceIds"), json::array({kPcmDeviceIdHexUpper}));
    EXPECT_EQ(j.at("signatureBytes"), 4);
    EXPECT_EQ(j.at("issuerCertificateChainSubjects"), json::array({kPcmLeafSubject, kPcmRootSubject}));
}

TEST_F(PrintTest, Pcm_MissingIssuerChain_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/missing_issuer_chain.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "issuerCertificateChain");
}

TEST_F(PrintTest, Pcm_DuplicateDeviceIds_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/duplicate_device_ids.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "device IDs");
}

TEST_F(PrintTest, Pcm_MalformedSignature_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/malformed_signature.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "signature");
}

TEST_F(PrintTest, Pcm_InvalidBase64_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/invalid_base64_leaf.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "issuerCertificateChain entry");
}

TEST_F(PrintTest, Pcm_InvalidMiddleChainEntry_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/invalid_middle_chain_entry.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "base64");
}

TEST_F(PrintTest, Pcm_InvalidRoot_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/invalid_root.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "base64");
}

TEST_F(PrintTest, Pcm_InvalidDer_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/malformed_der_leaf.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "issuerCertificateChain entry subject");
}

TEST_F(PrintTest, Pcm_TrailingDerBytes_UsesPrefixSubject) {
    const auto p = test::copy_test_data("pcm/trailing_der_leaf.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("issuerCertificateChainSubjects"), json::array({kPcmLeafSubject, kPcmRootSubject}));
}

TEST_F(PrintTest, Pcm_WronglyTypedIssuerChain_ReturnsInput) {
    const auto p = test::copy_test_data("pcm/wrongly_typed_issuer_chain.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kPcm;

    expect_print_input_error_contains(pp, "issuerCertificateChain");
}

// ─── ctx ─────────────────────────────────────────────────────────────────────

TEST_F(PrintTest, Ctx_Autodetect_SurfacesFields) {
    auto leaf = test_helpers::make_ephemeral_cert("PoE Test Leaf");
    const auto p = write_bytes("poe.ctx.cbor",
        test_helpers::build_ctx(make_protected_bytes(), make_payload_bytes(), {leaf.der}));
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("kind"), "ctx");
    EXPECT_EQ(j.at("protected").at("alg"), -51);
    EXPECT_EQ(j.at("protected").at("algName"), "ESP384");
    EXPECT_EQ(j.at("protected").at("signerName"), kSigner);
    EXPECT_EQ(j.at("corim").at("platformInstanceId"), kPiidHexUpper);
    EXPECT_EQ(j.at("corim").at("ownerName"), kOwner);
    ASSERT_TRUE(j.at("x5chain").at("present").get<bool>());
    EXPECT_EQ(j.at("x5chain").at("subjects").at(0), "PoE Test Leaf");
}

TEST_F(PrintTest, Ctx_LegacyES384AlgorithmName) {
    const auto p = write_bytes("poe.ctx.cbor",
        test_helpers::build_ctx(test_helpers::kProt, make_payload_bytes()));
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("protected").at("alg"), -35);
    EXPECT_EQ(j.at("protected").at("algName"), "ES384");
}

TEST_F(PrintTest, Ctx_DeferredX5chain) {
    const auto p = write_bytes("poe.ctx.cbor",
        test_helpers::build_ctx_x5chain_deferred(make_protected_bytes(), make_payload_bytes()));
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_TRUE(j.at("x5chain").at("deferred").get<bool>());
}

// Pretty output must neutralise control bytes in untrusted strings so an
// attacker-controlled signer name cannot inject ANSI escapes or rewrite lines.
TEST_F(PrintTest, Ctx_PrettyMode_EscapesControlBytesInSignerName) {
    const std::string evil_signer = "Evil\x1b[31mName\rHidden";
    const auto p = write_bytes("poe.ctx.cbor",
        test_helpers::build_ctx(make_protected_bytes(evil_signer), make_payload_bytes(), {}));
    PrintParams pp;
    pp.inputFile = p.string();  // pretty mode (json defaults to false)

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto out = cap.str();
    EXPECT_EQ(out.find('\x1b'), std::string::npos);          // no raw ESC
    EXPECT_EQ(out.find('\r'), std::string::npos);            // no raw CR
    EXPECT_NE(out.find("\\x1b"), std::string::npos);         // escaped ESC
    EXPECT_NE(out.find("\\x0d"), std::string::npos);         // escaped CR
}

// ─── tbs ─────────────────────────────────────────────────────────────────────
TEST_F(PrintTest, Tbs_Autodetect) {
    const auto tbs = compute_tbs(make_protected_bytes(), make_payload_bytes());
    const auto p = write_bytes("poe.tbs.cbor", tbs);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("kind"), "tbs");
    EXPECT_EQ(j.at("corim").at("platformInstanceId"), kPiidHexUpper);
}

// ─── signed-corim ────────────────────────────────────────────────────────────

TEST_F(PrintTest, SignedCorim_Autodetect_SurfacesFields) {
    auto leaf = test_helpers::make_ephemeral_cert("Production Leaf");
    const std::vector<uint8_t> raw_sig(96, 0x11);
    const auto sign1 = build_cose_sign1(make_protected_bytes(), {leaf.der},
                                        make_payload_bytes(), raw_sig);
    const auto p = write_bytes("poe.signed.corim.cbor", sign1);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_EQ(j.at("kind"), "signed-corim");
    EXPECT_TRUE(j.at("signaturePresent").get<bool>());
    EXPECT_EQ(j.at("signatureBytes"), 96);
    EXPECT_EQ(j.at("protected").at("alg"), -51);
    EXPECT_EQ(j.at("protected").at("algName"), "ESP384");
    EXPECT_EQ(j.at("protected").at("signerName"), kSigner);
    EXPECT_EQ(j.at("protected").at("refreshUri"), kRefreshUri);
    EXPECT_EQ(j.at("corim").at("platformInstanceId"), kPiidHexUpper);
    EXPECT_EQ(j.at("corim").at("ownerName"), kOwner);
    EXPECT_EQ(j.at("x5chain").at("subjects").at(0), "Production Leaf");
    EXPECT_FALSE(j.at("x5chain").at("debug").get<bool>());
}

TEST_F(PrintTest, SignedCorim_DebugLeafMarker) {
    auto leaf = test_helpers::make_ephemeral_cert("[DEBUG] E2E Signer");
    const std::vector<uint8_t> raw_sig(96, 0x22);
    const auto sign1 = build_cose_sign1(make_protected_bytes(), {leaf.der},
                                        make_payload_bytes(), raw_sig);
    const auto p = write_bytes("poe.signed.corim.cbor", sign1);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());
    EXPECT_TRUE(j.at("x5chain").at("debug").get<bool>());
}

// ─── pretty (text) mode + verbose ────────────────────────────────────────────

TEST_F(PrintTest, Ctx_PrettyVerbose_RendersOutput) {
    auto leaf = test_helpers::make_ephemeral_cert("PoE Test Leaf");
    const auto p = write_bytes("poe.ctx.cbor",
        test_helpers::build_ctx(make_protected_bytes(), make_payload_bytes(), {leaf.der}));
    PrintParams pp;
    pp.inputFile = p.string();
    pp.verbose   = true;  // pretty mode (json defaults to false)

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    EXPECT_FALSE(cap.str().empty());
}

TEST_F(PrintTest, Tbs_PrettyVerbose_RendersOutput) {
    const auto tbs = compute_tbs(make_protected_bytes(), make_payload_bytes());
    const auto p = write_bytes("poe.tbs.cbor", tbs);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.verbose   = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    EXPECT_FALSE(cap.str().empty());
}

TEST_F(PrintTest, SignedCorim_PrettyVerbose_RendersOutput) {
    auto leaf = test_helpers::make_ephemeral_cert("Production Leaf");
    const std::vector<uint8_t> raw_sig(96, 0x11);
    const auto sign1 = build_cose_sign1(make_protected_bytes(), {leaf.der},
                                        make_payload_bytes(), raw_sig);
    const auto p = write_bytes("poe.signed.corim.cbor", sign1);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.verbose   = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    EXPECT_FALSE(cap.str().empty());
}

TEST_F(PrintTest, Pcm_PrettyMode_RendersOutput) {
    const auto p = test::copy_test_data("pcm/valid.json", tmpDir / "pcm.json");
    PrintParams pp;
    pp.inputFile = p.string();  // pretty mode

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto out = cap.str();
    EXPECT_NE(out.find("kind: pcm"), std::string::npos);
    EXPECT_NE(out.find("platform-id"), std::string::npos);
    EXPECT_NE(out.find(kPiidHexUpper), std::string::npos);
    EXPECT_NE(out.find("device[0]"), std::string::npos);
    EXPECT_NE(out.find(kPcmDeviceIdHexUpper), std::string::npos);
    EXPECT_NE(out.find("4 bytes"), std::string::npos);
    EXPECT_NE(out.find("issuer certificate chain:"), std::string::npos);
    EXPECT_NE(out.find("cert[0]"), std::string::npos);
    EXPECT_NE(out.find("cert[1]"), std::string::npos);

    const auto leaf = out.find(kPcmLeafSubject);
    const auto root = out.find(kPcmRootSubject);
    EXPECT_NE(leaf, std::string::npos);
    EXPECT_NE(root, std::string::npos);
    EXPECT_LT(leaf, root);
}

// ─── --type override + mismatch ──────────────────────────────────────────────

TEST_F(PrintTest, TypeOverride_MatchesArtefact) {
    const auto p = write_json("ids.json",
        R"({"platformInstanceId":")" + kPiidHexUpper + R"("})");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kIdentifiers;
    EXPECT_EQ(run_print(pp), ExitCode::Success);
}

TEST_F(PrintTest, TypeOverride_MismatchReturnsInput) {
    // identifiers JSON parsed strictly as ctx CBOR must fail with no fallback.
    const auto p = write_json("ids.json",
        R"({"platformInstanceId":")" + kPiidHexUpper + R"("})");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kCtx;
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

TEST_F(PrintTest, TypeOverride_SignedCorimOnTbs_ReturnsInput) {
    const auto tbs = compute_tbs(make_protected_bytes(), make_payload_bytes());
    const auto p = write_bytes("poe.tbs.cbor", tbs);
    PrintParams pp;
    pp.inputFile = p.string();
    pp.type      = PrintArtifactType::kSignedCorim;
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

// ─── malformed / unreadable ──────────────────────────────────────────────────

TEST_F(PrintTest, MalformedJson_ReturnsInput) {
    const auto p = write_json("bad.json", "{ this is not json ");
    PrintParams pp;
    pp.inputFile = p.string();
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

TEST_F(PrintTest, MalformedCbor_ReturnsInput) {
    const auto p = write_bytes("bad.cbor", {0xFF, 0xFE, 0xFD, 0xFC});
    PrintParams pp;
    pp.inputFile = p.string();
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

TEST_F(PrintTest, UnreadableFile_ReturnsInput) {
    PrintParams pp;
    pp.inputFile = (tmpDir / "does_not_exist.bin").string();
    EXPECT_EQ(run_print(pp), ExitCode::Input);
}

// ─── JSON mode contract ──────────────────────────────────────────────────────

TEST_F(PrintTest, JsonMode_EmitsSingleObjectWithKind) {
    const auto p = write_json("ids.json",
        R"({"platformInstanceId":")" + kPiidHexUpper + R"("})");
    PrintParams pp;
    pp.inputFile = p.string();
    pp.json      = true;

    CoutCapture cap;
    ASSERT_EQ(run_print(pp), ExitCode::Success);
    const auto j = json::parse(cap.str());  // must be a single, well-formed object
    ASSERT_TRUE(j.is_object());
    EXPECT_TRUE(j.contains("kind"));
}

// ─── --type token parsing ────────────────────────────────────────────────────

TEST(PrintArtifactTypeParse, ValidTokensMapToEnum) {
    const std::pair<std::string, PrintArtifactType> cases[] = {
        {"identifiers",  PrintArtifactType::kIdentifiers},
        {"ctx",          PrintArtifactType::kCtx},
        {"tbs",          PrintArtifactType::kTbs},
        {"signed-corim", PrintArtifactType::kSignedCorim},
        {"pcm",          PrintArtifactType::kPcm},
    };
    for (const auto& [token, expected] : cases) {
        std::istringstream in(token);
        PrintArtifactType type = PrintArtifactType::kAuto;
        in >> type;
        EXPECT_FALSE(in.fail()) << "token: " << token;
        EXPECT_EQ(type, expected) << "token: " << token;
    }
}

TEST(PrintArtifactTypeParse, UnknownTokenSetsFailbit) {
    std::istringstream in("bogus");
    PrintArtifactType type = PrintArtifactType::kAuto;
    in >> type;
    EXPECT_TRUE(in.fail());
}

// ─── CLI parsing ─────────────────────────────────────────────────────────

TEST(PrintParseTest, PrintHelp_ReturnsZero) {
    auto r = runParse({"poe-gen-tool", "print", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(PrintParseTest, PrintNoInputFile_ReturnsUsageError) {
    auto r = runParse({"poe-gen-tool", "print"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(PrintParseTest, PrintUnknownType_ReturnsUsageError) {
    auto r = runParse({"poe-gen-tool", "print", "--type", "bogus", "f.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(PrintParseTest, DuplicateJson_ReturnsError) {
    auto r = runParse({"poe-gen-tool", "print", "--json", "--json", "f.bin"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

}  // namespace intel::dcap::poe::gen
