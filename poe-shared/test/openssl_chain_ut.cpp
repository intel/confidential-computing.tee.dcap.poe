/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_chain.h"
#include "test_openssl_utils.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <cstddef>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::shared {

namespace {

X509Ptr duplicate_cert(const X509* certificate) {
    return X509Ptr{X509_dup(certificate)};
}

TEST(ExtractLeafCnTest, ValidChain_ReturnsLeafCn) {
    auto key                         = test::generate_key();
    auto cert                        = test::create_self_signed_cert("leaf.example.com", key.get());
    const std::vector<std::byte> der = test::cert_to_der(cert.get());

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto leaf_cn                                = extract_leaf_cn(x5chain);

    ASSERT_TRUE(leaf_cn.has_value());
    EXPECT_EQ(*leaf_cn, "leaf.example.com");
}

TEST(ExtractLeafCnTest, ValidCertWithTrailingBytes_ReturnsLeafCn) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("trailing-leaf.example.com", key.get());
    auto der  = test::cert_to_der(cert.get());
    der.push_back(std::byte{0x00});

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto leaf_cn                                = extract_leaf_cn(x5chain);

    ASSERT_TRUE(leaf_cn.has_value());
    EXPECT_EQ(*leaf_cn, "trailing-leaf.example.com");
}

TEST(ExtractLeafCnTest, EmptyChain_Throws) {
    const std::vector<std::vector<std::byte>> x5chain;
    EXPECT_THROW((void) extract_leaf_cn(x5chain), std::runtime_error);
}

TEST(ExtractLeafCnTest, InvalidDer_Throws) {
    const std::vector<std::vector<std::byte>> x5chain = {{std::byte{0x00}, std::byte{0x01}, std::byte{0x02}}};
    EXPECT_THROW((void) extract_leaf_cn(x5chain), std::runtime_error);
}

TEST(ExtractLeafCnTest, ValidCertWithNoCn_ReturnsNullopt) {
    auto key   = test::generate_key();
    X509* cert = X509_new();
    ASSERT_NE(cert, nullptr);
    X509Ptr cert_ptr(cert, X509Deleter{});

    ASN1_INTEGER_set(X509_get_serialNumber(cert), 1);
    ASSERT_NE(ASN1_TIME_adj(X509_getm_notBefore(cert), test::TEST_CERTIFICATE_TIME, 0, 0), nullptr);
    ASSERT_NE(ASN1_TIME_adj(X509_getm_notAfter(cert), test::TEST_CERTIFICATE_TIME, 0, 3600 * 24), nullptr);
    X509_set_pubkey(cert, key.get());

    // Subject name with no commonName entry (an organizationName instead).
    X509_NAME* name = X509_get_subject_name(cert);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8, reinterpret_cast<const unsigned char*>("no-cn-org"), -1, -1,
                               0);
    X509_set_issuer_name(cert, name);
    ASSERT_NE(X509_sign(cert, key.get(), EVP_sha256()), 0);

    const std::vector<std::byte> der                  = test::cert_to_der(cert);
    const std::vector<std::vector<std::byte>> x5chain = {der};

    EXPECT_FALSE(extract_leaf_cn(x5chain).has_value());
}

TEST(ExtractSubjectsTest, ValidChain_ReturnsOneLineSubjects) {
    auto key                         = test::generate_key();
    auto cert                        = test::create_self_signed_cert("subject.example.com", key.get());
    const std::vector<std::byte> der = test::cert_to_der(cert.get());

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto subjects                               = extract_subjects(x5chain);

    ASSERT_EQ(subjects.size(), 1U);
    ASSERT_TRUE(subjects[0].has_value());
    EXPECT_NE(subjects[0]->find("subject.example.com"), std::string::npos);
}

TEST(ExtractSubjectsTest, ValidCertWithTrailingBytes_ReturnsOneLineSubject) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("trailing-subject.example.com", key.get());
    auto der  = test::cert_to_der(cert.get());
    der.push_back(std::byte{0x00});

    const std::vector<std::vector<std::byte>> x5chain = {der};
    const auto subjects                               = extract_subjects(x5chain);

    ASSERT_EQ(subjects.size(), 1U);
    ASSERT_TRUE(subjects[0].has_value());
    EXPECT_NE(subjects[0]->find("trailing-subject.example.com"), std::string::npos);
}

TEST(ExtractSubjectsTest, EmptyChain_ReturnsEmptyVector) {
    const std::vector<std::vector<std::byte>> x5chain;
    EXPECT_TRUE(extract_subjects(x5chain).empty());
}

TEST(ExtractSubjectsTest, InvalidDerAmongValid_ReturnsNulloptForInvalidEntry) {
    auto key                             = test::generate_key();
    auto cert                            = test::create_self_signed_cert("valid.example.com", key.get());
    const std::vector<std::byte> der     = test::cert_to_der(cert.get());
    const std::vector<std::byte> garbage = {std::byte{0xDE}, std::byte{0xAD}, std::byte{0xBE}, std::byte{0xEF}};

    const std::vector<std::vector<std::byte>> x5chain = {der, garbage};
    const auto subjects                               = extract_subjects(x5chain);

    ASSERT_EQ(subjects.size(), 2U);
    ASSERT_TRUE(subjects[0].has_value());
    EXPECT_NE(subjects[0]->find("valid.example.com"), std::string::npos);
    EXPECT_FALSE(subjects[1].has_value());
}

TEST(X509ChainVerificationTest, VerifiesSingleSelfSignedLeafAgainstExplicitAnchor) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("anchor.example.com", key.get(), true);

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));
    std::vector<X509Ptr> trusted;
    trusted.push_back(duplicate_cert(chain.front().get()));

    EXPECT_TRUE(verify_x509_chain(chain, trusted, {}).valid);
}

TEST(X509ChainVerificationTest, VerifiesAgainstCallerOwnedTrustStore) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto intermediate_key = test::generate_key();
    auto intermediate =
        test::create_signed_cert("intermediate.example.com", intermediate_key.get(), root.get(), root_key.get(), true);
    auto leaf_key = test::generate_key();
    auto leaf =
        test::create_signed_cert("leaf.example.com", leaf_key.get(), intermediate.get(), intermediate_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(intermediate));

    X509StorePtr store{X509_STORE_new()};
    ASSERT_TRUE(store);
    ASSERT_EQ(X509_STORE_add_cert(store.get(), root.get()), 1);

    X509ChainVerificationOptions options;
    options.verification_time = test::TEST_CERTIFICATE_TIME;
    EXPECT_TRUE(verify_x509_chain(chain, store.get(), options).valid);
}

TEST(X509ChainVerificationTest, CallerStorePartialChainFlagDoesNotOverrideOption) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto intermediate_key = test::generate_key();
    auto intermediate =
        test::create_signed_cert("intermediate.example.com", intermediate_key.get(), root.get(), root_key.get(), true);
    auto leaf_key = test::generate_key();
    auto leaf =
        test::create_signed_cert("leaf.example.com", leaf_key.get(), intermediate.get(), intermediate_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));

    X509StorePtr store{X509_STORE_new()};
    ASSERT_TRUE(store);
    ASSERT_EQ(X509_STORE_add_cert(store.get(), intermediate.get()), 1);
    ASSERT_EQ(X509_STORE_set_flags(store.get(), X509_V_FLAG_PARTIAL_CHAIN), 1);

    EXPECT_FALSE(verify_x509_chain(chain, store.get(), {}).valid);
}

TEST(X509ChainVerificationTest, CallerStoreTimeFlagDoesNotOverrideNoTimeOption) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("future.example.com", key.get(), true, 3600, 7200);

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));

    X509StorePtr store{X509_STORE_new()};
    ASSERT_TRUE(store);
    ASSERT_EQ(X509_STORE_add_cert(store.get(), chain.front().get()), 1);
    ASSERT_EQ(X509_STORE_set_flags(store.get(), X509_V_FLAG_USE_CHECK_TIME), 1);

    X509_VERIFY_PARAM* parameters = X509_STORE_get0_param(store.get());
    ASSERT_NE(parameters, nullptr);
    X509_VERIFY_PARAM_set_time(parameters, test::TEST_CERTIFICATE_TIME);

    EXPECT_TRUE(verify_x509_chain(chain, store.get(), {}).valid);
}

TEST(X509ChainVerificationTest, ValidAdjacentEdgesReturnValid) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto leaf_key = test::generate_key();
    auto leaf     = test::create_signed_cert("leaf.example.com", leaf_key.get(), root.get(), root_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(root));

    EXPECT_TRUE(verify_x509_chain_edges(chain).valid);
}

TEST(X509ChainVerificationTest, WrongIssuerSubjectEdgeReturnsInvalid) {
    auto root_key  = test::generate_key();
    auto root      = test::create_self_signed_cert("root.example.com", root_key.get(), true);
    auto other_key = test::generate_key();
    auto other     = test::create_self_signed_cert("other.example.com", other_key.get(), true);

    auto leaf_key = test::generate_key();
    auto leaf     = test::create_signed_cert("leaf.example.com", leaf_key.get(), root.get(), root_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(other));

    EXPECT_FALSE(verify_x509_chain_edges(chain).valid);
}

TEST(X509ChainVerificationTest, WrongEdgeSignatureReturnsInvalid) {
    auto root_key  = test::generate_key();
    auto root      = test::create_self_signed_cert("root.example.com", root_key.get(), true);
    auto wrong_key = test::generate_key();
    auto leaf_key  = test::generate_key();
    auto leaf      = test::create_signed_cert("leaf.example.com", leaf_key.get(), root.get(), wrong_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(root));

    EXPECT_FALSE(verify_x509_chain_edges(chain).valid);
}

TEST(X509ChainVerificationTest, EmptyAndSingleChainsHaveNoEdgesToValidate) {
    EXPECT_TRUE(verify_x509_chain_edges(std::span<const X509Ptr>{}).valid);

    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("single.example.com", key.get());
    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));

    EXPECT_TRUE(verify_x509_chain_edges(chain).valid);
}

TEST(X509ChainVerificationTest, NullChainSetupThrowsChainVerificationError) {
    std::vector<X509Ptr> chain(1);
    EXPECT_THROW((void)verify_x509_chain_edges(chain), ChainVerificationError);
}

TEST(X509ChainVerificationTest, ChainEdgeOptionControlsAdjacentValidation) {
    auto root_key  = test::generate_key();
    auto root      = test::create_self_signed_cert("root.example.com", root_key.get(), true);
    auto other_key = test::generate_key();
    auto other     = test::create_self_signed_cert("other.example.com", other_key.get(), true);

    auto leaf_key = test::generate_key();
    auto leaf     = test::create_signed_cert("leaf.example.com", leaf_key.get(), root.get(), root_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(other));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(root));

    EXPECT_TRUE(verify_x509_chain(chain, trusted, {}).valid);

    X509ChainVerificationOptions options;
    options.validate_chain_edges = true;
    EXPECT_FALSE(verify_x509_chain(chain, trusted, options).valid);
}

TEST(X509ChainVerificationTest, ChainEdgeValidationExcludesTrustedTerminal) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto intermediate_key = test::generate_key();
    auto intermediate =
        test::create_signed_cert("intermediate.example.com", intermediate_key.get(), root.get(), root_key.get(), true);
    auto leaf_key = test::generate_key();
    auto leaf =
        test::create_signed_cert("leaf.example.com", leaf_key.get(), intermediate.get(), intermediate_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(intermediate));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(root));

    X509ChainVerificationOptions options;
    options.validate_chain_edges = true;
    EXPECT_TRUE(verify_x509_chain(chain, trusted, options).valid);
    EXPECT_TRUE(verify_x509_chain_edges(chain).valid);
}

TEST(X509ChainVerificationTest, NullTrustStoreThrowsChainVerificationError) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("leaf.example.com", key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));

    try {
        (void) verify_x509_chain(chain, nullptr, {});
        FAIL() << "expected ChainVerificationError";
    } catch (const ChainVerificationError& error) {
        EXPECT_NE(std::string(error.what()).find("X.509 chain verification setup failed"), std::string::npos);
    }
}

TEST(X509ChainVerificationTest, VerifiesIntermediatePathAgainstExplicitRoot) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto intermediate_key = test::generate_key();
    auto intermediate =
        test::create_signed_cert("intermediate.example.com", intermediate_key.get(), root.get(), root_key.get(), true);
    auto leaf_key = test::generate_key();
    auto leaf =
        test::create_signed_cert("leaf.example.com", leaf_key.get(), intermediate.get(), intermediate_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    chain.push_back(std::move(intermediate));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(root));

    EXPECT_TRUE(verify_x509_chain(chain, trusted, {}).valid);
}

TEST(X509ChainVerificationTest, DoesNotInferTrustFromPresentedChain) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("untrusted.example.com", key.get(), true);

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));

    EXPECT_FALSE(verify_x509_chain(chain, std::span<const X509Ptr>{}, {}).valid);
}

TEST(X509ChainVerificationTest, RejectsWrongExplicitAnchor) {
    auto leaf_key  = test::generate_key();
    auto leaf_cert = test::create_self_signed_cert("leaf.example.com", leaf_key.get(), true);
    auto wrong_key = test::generate_key();
    auto wrong     = test::create_self_signed_cert("wrong.example.com", wrong_key.get(), true);

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf_cert));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(wrong));

    EXPECT_FALSE(verify_x509_chain(chain, trusted, {}).valid);
}

TEST(X509ChainVerificationTest, IgnoresExactDuplicateTrustedCertificates) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto leaf_key = test::generate_key();
    auto leaf     = test::create_signed_cert("leaf.example.com", leaf_key.get(), root.get(), root_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(root));
    trusted.push_back(duplicate_cert(trusted.front().get()));

    EXPECT_TRUE(verify_x509_chain(chain, trusted, {}).valid);
}

TEST(X509ChainVerificationTest, RejectsNullChainAndTrustedEntriesWithChainVerificationError) {
    std::vector<X509Ptr> null_chain(1);
    std::vector<X509Ptr> empty_trusted;
    EXPECT_THROW(
        (void) verify_x509_chain(null_chain, empty_trusted, {}),
        ChainVerificationError);

    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("leaf.example.com", key.get());
    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));
    chain.emplace_back();
    EXPECT_THROW(
        (void) verify_x509_chain(chain, empty_trusted, {}), ChainVerificationError);

    std::vector<X509Ptr> non_empty_chain;
    non_empty_chain.push_back(test::create_self_signed_cert("trusted.example.com", key.get()));
    std::vector<X509Ptr> null_trusted(1);
    EXPECT_THROW(
        (void) verify_x509_chain(non_empty_chain, null_trusted, {}),
        ChainVerificationError);
}

TEST(X509ChainVerificationTest, AppliesSpecifiedTimeAndNoTimeCheck) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("future.example.com", key.get(), true, 3600, 7200);

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(cert));
    std::vector<X509Ptr> trusted;
    trusted.push_back(duplicate_cert(chain.front().get()));

    X509ChainVerificationOptions options;
    options.verification_time                = test::TEST_CERTIFICATE_TIME;
    const X509ChainVerificationResult result = verify_x509_chain(chain, trusted, options);
    EXPECT_FALSE(result.valid);
    ASSERT_TRUE(result.message.has_value());
    EXPECT_NE(result.message->find("certificate is not yet valid"), std::string::npos);

    options.verification_time.reset();
    EXPECT_TRUE(verify_x509_chain(chain, trusted, options).valid);

    options.verification_time = test::TEST_CERTIFICATE_TIME + 5400;
    EXPECT_TRUE(verify_x509_chain(chain, trusted, options).valid);
}

TEST(X509ChainVerificationTest, RequiresPartialChainPolicyForNonSelfSignedAnchor) {
    auto root_key = test::generate_key();
    auto root     = test::create_self_signed_cert("root.example.com", root_key.get(), true);

    auto intermediate_key = test::generate_key();
    auto intermediate =
        test::create_signed_cert("intermediate.example.com", intermediate_key.get(), root.get(), root_key.get(), true);
    auto leaf_key = test::generate_key();
    auto leaf =
        test::create_signed_cert("leaf.example.com", leaf_key.get(), intermediate.get(), intermediate_key.get());

    std::vector<X509Ptr> chain;
    chain.push_back(std::move(leaf));
    std::vector<X509Ptr> trusted;
    trusted.push_back(std::move(intermediate));

    EXPECT_FALSE(verify_x509_chain(chain, trusted, {}).valid);

    X509ChainVerificationOptions options;
    options.allow_partial_chain = true;
    EXPECT_TRUE(verify_x509_chain(chain, trusted, options).valid);
}

}  // namespace

}  // namespace intel::dcap::poe::shared
