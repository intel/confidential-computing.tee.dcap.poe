/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ctx_test_helpers.h"
#include "pem_test_helpers.h"
#include "cose_utils.h"
#include "file_utils.h"
#include "temp_dir.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

class CoseUtilsTest : public ::testing::Test {
protected:
    test::TempDir tmpDir;
};

}  // namespace

// ─── require_raw_es384_signature ─────────────────────────────────────────────

TEST(RequireRawEs384Signature, WrongSize_Throws) {
    EXPECT_THROW((void)require_raw_es384_signature(std::vector<uint8_t>(64, 0x00)),
                 std::runtime_error);
}

TEST(RequireRawEs384Signature, CorrectRawSize_Returned) {
    const std::vector<uint8_t> raw(96, 0x01);
    EXPECT_EQ(require_raw_es384_signature(raw), raw);
}

TEST(ProtectedHeaderAlgorithmName, DecodesKnownAndUnknownAlgorithms) {
    EXPECT_EQ(cose_algorithm_name(-51), "ESP384");
    EXPECT_EQ(cose_algorithm_name(-35), "ES384");
    EXPECT_EQ(cose_algorithm_name(999), "alg(999)");
    EXPECT_EQ(protected_header_algorithm_name({0xA1, 0x01, 0x38, 0x32}), "ESP384");
    EXPECT_EQ(protected_header_algorithm_name({0xA1, 0x01, 0x38, 0x22}), "ES384");
    EXPECT_EQ(protected_header_algorithm_name({0xA1, 0x01, 0x19, 0x03, 0xE7}), "alg(999)");
    EXPECT_EQ(protected_header_algorithm_name({0xA0}), "unknown");
    EXPECT_EQ(protected_header_algorithm_name({0xA1, 0x01, 0x60}), "unknown");
    EXPECT_EQ(protected_header_algorithm_name({0xFF}), "unknown");
}

// ─── subject_common_name ─────────────────────────────────────────────────────

TEST(SubjectCommonName, GarbageDer_ReturnsNullopt) {
    EXPECT_FALSE(subject_common_name({0x00, 0x01, 0x02, 0x03}).has_value());
}

TEST(SubjectCommonName, ValidCert_ReturnsCn) {
    auto leaf = test_helpers::make_ephemeral_cert("PoE Leaf CN");
    const auto cn = subject_common_name(leaf.der);
    ASSERT_TRUE(cn.has_value());
    EXPECT_EQ(*cn, "PoE Leaf CN");
}

// ─── assert_key_matches_cert ─────────────────────────────────────────────────

TEST(AssertKeyMatchesCert, InvalidDer_Throws) {
    auto key = test_helpers::make_ec_key("P-384");
    EXPECT_THROW(assert_key_matches_cert(key.get(), {0x00, 0x01}),
                 std::runtime_error);
}

TEST(AssertKeyMatchesCert, MismatchedKey_Throws) {
    auto leaf = test_helpers::make_ephemeral_cert("Leaf");
    auto other = test_helpers::make_ec_key("P-384");
    EXPECT_THROW(assert_key_matches_cert(other.get(), leaf.der),
                 std::runtime_error);
}

TEST(AssertKeyMatchesCert, MatchingKey_NoThrow) {
    auto leaf = test_helpers::make_ephemeral_cert("Leaf");
    EXPECT_NO_THROW(assert_key_matches_cert(leaf.key.get(), leaf.der));
}

// ─── load_ec_p384_private_key ────────────────────────────────────────────────

TEST_F(CoseUtilsTest, LoadKey_WrongCurve_Throws) {
    auto key = test_helpers::make_ec_key("P-256");
    const auto path = tmpDir / "p256.key";
    test_helpers::write_privkey_pem(key.get(), path);
    EXPECT_THROW((void)load_ec_p384_private_key(path.string()), std::runtime_error);
}

TEST_F(CoseUtilsTest, LoadKey_NotPem_Throws) {
    const auto path = tmpDir / "garbage.key";
    shared::write_file(path, "not a pem file");
    std::filesystem::permissions(path,
                                 std::filesystem::perms::owner_read |
                                     std::filesystem::perms::owner_write,
                                 std::filesystem::perm_options::replace);
    EXPECT_THROW((void)load_ec_p384_private_key(path.string()), std::runtime_error);
}

TEST_F(CoseUtilsTest, LoadKey_MissingFile_Throws) {
    EXPECT_THROW((void)load_ec_p384_private_key((tmpDir / "nope.key").string()),
                 std::runtime_error);
}

}  // namespace intel::dcap::poe::gen
