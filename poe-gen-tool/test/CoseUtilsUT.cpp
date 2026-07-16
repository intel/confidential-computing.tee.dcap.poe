/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "ctx_test_helpers.h"
#include "pem_test_helpers.h"
#include "cose_utils.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

using namespace intel::dcap::poe::gen;
using namespace intel::dcap::poe::gen::test_helpers;

namespace {

class CoseUtilsTest : public ::testing::Test {
protected:
    std::filesystem::path tmpDir;
    void SetUp() override {
        tmpDir = std::filesystem::temp_directory_path() /
                 ("poe_cose_utils_ut_" +
                  std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::filesystem::create_directories(tmpDir);
    }
    void TearDown() override {
        std::error_code ec;
        std::filesystem::remove_all(tmpDir, ec);
    }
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

// ─── subject_common_name ─────────────────────────────────────────────────────

TEST(SubjectCommonName, GarbageDer_ReturnsNullopt) {
    EXPECT_FALSE(subject_common_name({0x00, 0x01, 0x02, 0x03}).has_value());
}

TEST(SubjectCommonName, ValidCert_ReturnsCn) {
    auto leaf = make_ephemeral_cert("PoE Leaf CN");
    const auto cn = subject_common_name(leaf.der);
    ASSERT_TRUE(cn.has_value());
    EXPECT_EQ(*cn, "PoE Leaf CN");
}

// ─── assert_key_matches_cert ─────────────────────────────────────────────────

TEST(AssertKeyMatchesCert, InvalidDer_Throws) {
    auto key = make_ec_key("P-384");
    EXPECT_THROW(assert_key_matches_cert(key.get(), {0x00, 0x01}),
                 std::runtime_error);
}

TEST(AssertKeyMatchesCert, MismatchedKey_Throws) {
    auto leaf = make_ephemeral_cert("Leaf");
    auto other = make_ec_key("P-384");
    EXPECT_THROW(assert_key_matches_cert(other.get(), leaf.der),
                 std::runtime_error);
}

TEST(AssertKeyMatchesCert, MatchingKey_NoThrow) {
    auto leaf = make_ephemeral_cert("Leaf");
    EXPECT_NO_THROW(assert_key_matches_cert(leaf.key.get(), leaf.der));
}

// ─── load_ec_p384_private_key ────────────────────────────────────────────────

TEST_F(CoseUtilsTest, LoadKey_WrongCurve_Throws) {
    auto key = make_ec_key("P-256");
    const auto path = tmpDir / "p256.key";
    write_privkey_pem(key.get(), path);
    EXPECT_THROW((void)load_ec_p384_private_key(path.string()), std::runtime_error);
}

TEST_F(CoseUtilsTest, LoadKey_NotPem_Throws) {
    const auto path = tmpDir / "garbage.key";
    {
        std::ofstream f(path, std::ios::binary);
        f << "not a pem file";
    }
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
