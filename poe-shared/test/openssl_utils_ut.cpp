/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "openssl_utils.h"
#include "test_openssl_utils.h"

#include <gtest/gtest.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <chrono>
#include <cstddef>
#include <ctime>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::shared {
namespace {

std::chrono::sys_seconds utc_time(int year, unsigned month, unsigned day, int hour, int minute, int second) {
    const auto date =
        std::chrono::sys_days{std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}};
    return std::chrono::sys_seconds{date.time_since_epoch() + std::chrono::hours{hour} +
                                    std::chrono::minutes{minute} + std::chrono::seconds{second}};
}

}  // namespace

TEST(OpenSslErrorDecoderTest, DrainsQueueAndFlagsAllocationFailureAnywhere) {
    ERR_clear_error();
    ERR_raise(ERR_LIB_CRYPTO, ERR_R_MALLOC_FAILURE);
    ERR_raise(ERR_LIB_CRYPTO, ERR_R_INTERNAL_ERROR);

    const auto errors = decode_openssl_errors();

    EXPECT_EQ(errors.text, "malloc failure; internal error");
    EXPECT_TRUE(errors.allocation_failure);
    EXPECT_EQ(ERR_get_error(), 0U);
}

TEST(OpenSslAliasTest, OwnsExtensionValuesWithMatchingOpenSslDeleters) {
    BasicConstraintsPtr basic_constraints{BASIC_CONSTRAINTS_new()};
    ASSERT_NE(basic_constraints, nullptr);

    Asn1BitStringPtr key_usage{ASN1_BIT_STRING_new()};
    ASSERT_NE(key_usage, nullptr);
}

TEST(IsEcP384Test, AcceptsNistP384) {
    EVPKeyPtr pkey{EVP_EC_gen("P-384")};
    ASSERT_TRUE(pkey);

    EXPECT_TRUE(is_ec_p384(pkey.get()));
}

TEST(IsEcP384Test, RejectsBrainpoolP384) {
    EVPKeyPtr pkey{EVP_EC_gen("brainpoolP384r1")};
    ASSERT_TRUE(pkey);
    ASSERT_EQ(EVP_PKEY_get_bits(pkey.get()), 384);

    EXPECT_FALSE(is_ec_p384(pkey.get()));
}

TEST(IsEcP384Test, RejectsNonEcAndNullKeys) {
    EXPECT_FALSE(is_ec_p384(nullptr));

    EVPKeyPtr pkey{EVP_RSA_gen(2048)};
    ASSERT_TRUE(pkey);
    EXPECT_FALSE(is_ec_p384(pkey.get()));
}

TEST(ParseX509DerTest, RequiresFullInputConsumption) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("strict.example.com", key.get());
    auto der  = test::cert_to_der(cert.get());
    ASSERT_FALSE(der.empty());

    EXPECT_TRUE(parse_x509_der(std::span<const std::byte>(der.data(), der.size())));
    der.push_back(std::byte{0x00});
    EXPECT_FALSE(parse_x509_der(std::span<const std::byte>(der.data(), der.size())));
}

TEST(PemX509Test, ParsesAndSerializesOneCertificate) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("pem.example.com", key.get());

    const auto pem = serialize_x509_pem(cert.get());
    ASSERT_TRUE(pem.has_value());
    ASSERT_NE(pem->find("-----BEGIN CERTIFICATE-----"), std::string::npos);

    const auto parsed = parse_x509_pem(*pem);
    ASSERT_TRUE(parsed);
    EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(cert.get()), X509_get_subject_name(parsed.get())), 0);
    EXPECT_TRUE(parse_x509_pem(*pem + "\n"));
    EXPECT_FALSE(parse_x509_pem(*pem + "trailing"));
}

TEST(PemX509BundleTest, ParsesMultipleCertificatesSeparatedByWhitespace) {
    auto first_key   = test::generate_key();
    auto first_cert  = test::create_self_signed_cert("first.pem.example.com", first_key.get());
    auto second_key  = test::generate_key();
    auto second_cert = test::create_self_signed_cert("second.pem.example.com", second_key.get());

    const auto first_pem  = serialize_x509_pem(first_cert.get());
    const auto second_pem = serialize_x509_pem(second_cert.get());
    ASSERT_TRUE(first_pem.has_value());
    ASSERT_TRUE(second_pem.has_value());

    std::string bundle{" \t"};
    bundle += *first_pem;
    bundle += "\r\n \t";
    bundle += *second_pem;
    bundle += "\n";

    const auto parsed = parse_x509_pem_bundle(bundle);
    ASSERT_TRUE(parsed.has_value());
    ASSERT_EQ(parsed->size(), 2U);
    EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(first_cert.get()), X509_get_subject_name(parsed->at(0).get())), 0);
    EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(second_cert.get()), X509_get_subject_name(parsed->at(1).get())), 0);

    const auto single = parse_x509_pem_bundle(*first_pem);
    ASSERT_TRUE(single.has_value());
    ASSERT_EQ(single->size(), 1U);
    EXPECT_EQ(X509_NAME_cmp(X509_get_subject_name(first_cert.get()), X509_get_subject_name(single->front().get())), 0);
}

TEST(PemX509BundleTest, RejectsEmptyAndWhitespaceOnlyInput) {
    EXPECT_FALSE(parse_x509_pem_bundle("").has_value());
    EXPECT_FALSE(parse_x509_pem_bundle(" \t\r\n").has_value());
}

TEST(PemX509BundleTest, RejectsJunkAndIncompletePemMarkers) {
    EXPECT_FALSE(parse_x509_pem_bundle("not a certificate").has_value());
    EXPECT_FALSE(parse_x509_pem_bundle("-----BEGIN CERTIFICATE-----").has_value());
    EXPECT_FALSE(parse_x509_pem_bundle("-----BEGIN CERTIFICATE----").has_value());
    EXPECT_FALSE(parse_x509_pem_bundle("-----BEGIN CERTIFICATE-----\nnot complete").has_value());
}

TEST(PemX509BundleTest, RejectsMalformedCertificatesAndTrailingNonWhitespace) {
    constexpr std::string_view MALFORMED_CERTIFICATE =
        "-----BEGIN CERTIFICATE-----\nnot a certificate\n-----END CERTIFICATE-----\n";
    EXPECT_FALSE(parse_x509_pem_bundle(MALFORMED_CERTIFICATE).has_value());

    auto key       = test::generate_key();
    auto cert      = test::create_self_signed_cert("trailing.pem.example.com", key.get());
    const auto pem = serialize_x509_pem(cert.get());
    ASSERT_TRUE(pem.has_value());
    EXPECT_FALSE(parse_x509_pem_bundle(*pem + "trailing").has_value());
}

TEST(Asn1TimeTest, ConvertsValidTimeToUtcSeconds) {
    ASN1_TIME* asn1_time = ASN1_TIME_new();
    ASSERT_NE(asn1_time, nullptr);
    ASSERT_EQ(ASN1_TIME_set_string(asn1_time, "20260612115155Z"), 1);

    const auto seconds = asn1_time_to_utc_seconds(asn1_time);
    ASN1_TIME_free(asn1_time);

    ASSERT_TRUE(seconds.has_value());
    const auto expected =
        std::chrono::sys_seconds{std::chrono::sys_days{std::chrono::year{2026} / std::chrono::June / 12} +
                                 std::chrono::hours{11} + std::chrono::minutes{51} + std::chrono::seconds{55}};
    EXPECT_EQ(*seconds, expected.time_since_epoch().count());
}

TEST(Asn1TimeTest, RejectsNullAndMalformedValues) {
    EXPECT_FALSE(asn1_time_to_utc_seconds(nullptr).has_value());

    ASN1_TIME* asn1_time = ASN1_TIME_new();
    ASSERT_NE(asn1_time, nullptr);
    ASN1_TIME_set_string(asn1_time, "not-a-date");
    EXPECT_FALSE(asn1_time_to_utc_seconds(asn1_time).has_value());
    ASN1_TIME_free(asn1_time);
}

TEST(X509ValidityWindowTest, IncludesExactWholeSecondBoundaries) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "20260612000000Z"), 1);
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "20260612010000Z"), 1);

    const auto window = extract_x509_validity_window(cert.get());
    ASSERT_TRUE(window.has_value());
    const auto expected_not_before = utc_time(2026, 6, 12, 0, 0, 0);
    const auto expected_not_after  = utc_time(2026, 6, 12, 1, 0, 0);
    EXPECT_EQ(window->not_before, expected_not_before);
    EXPECT_EQ(window->not_after, expected_not_after);
    EXPECT_TRUE(is_time_within_x509_validity_window(*window, expected_not_before));
    EXPECT_TRUE(is_time_within_x509_validity_window(*window, expected_not_after));
}

TEST(X509ValidityWindowTest, PreservesYear9999ValidityTimestamps) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "99990101000000Z"), 1);
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "99991231235959Z"), 1);

    const auto window = extract_x509_validity_window(cert.get());
    ASSERT_TRUE(window.has_value());
    const auto expected_not_before = std::chrono::sys_seconds{std::chrono::seconds{253370764800LL}};
    const auto expected_not_after  = std::chrono::sys_seconds{std::chrono::seconds{253402300799LL}};
    EXPECT_EQ(window->not_before.time_since_epoch().count(), expected_not_before.time_since_epoch().count());
    EXPECT_EQ(window->not_after.time_since_epoch().count(), expected_not_after.time_since_epoch().count());
}

TEST(X509ValidityWindowTest, RejectsTimesBeforeOrAfterWindow) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "20260612000000Z"), 1);
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "20260612010000Z"), 1);

    const auto window = extract_x509_validity_window(cert.get());
    ASSERT_TRUE(window.has_value());
    EXPECT_FALSE(is_time_within_x509_validity_window(*window, window->not_before - std::chrono::seconds{1}));
    EXPECT_FALSE(is_time_within_x509_validity_window(*window, window->not_after + std::chrono::seconds{1}));
}

TEST(X509ValidityWindowTest, PreservesSubsecondBoundaryComparisons) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "20260612000000Z"), 1);
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "20260612010000Z"), 1);

    const auto window = extract_x509_validity_window(cert.get());
    ASSERT_TRUE(window.has_value());
    const auto clock_tick = std::chrono::system_clock::duration{1};
    EXPECT_FALSE(is_time_within_x509_validity_window(*window, window->not_before - clock_tick));
    EXPECT_TRUE(is_time_within_x509_validity_window(*window, window->not_before + clock_tick));
    EXPECT_TRUE(is_time_within_x509_validity_window(*window, window->not_after - clock_tick));
    EXPECT_FALSE(is_time_within_x509_validity_window(*window, window->not_after + clock_tick));
}

TEST(X509ValidityWindowTest, RejectsNullMalformedAndMissingValidityTimestamps) {
    EXPECT_FALSE(extract_x509_validity_window(nullptr).has_value());

    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_STRING_set(X509_getm_notBefore(cert.get()), "not-a-date", -1), 1);
    EXPECT_FALSE(extract_x509_validity_window(cert.get()).has_value());

    X509Ptr empty_certificate{X509_new()};
    ASSERT_TRUE(empty_certificate);
    EXPECT_FALSE(extract_x509_validity_window(empty_certificate.get()).has_value());
}

TEST(X509ValidityWindowTest, RejectsReversedValidityWindow) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("validity.example.com", key.get());
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert.get()), "20260612010000Z"), 1);
    ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert.get()), "20260612000000Z"), 1);

    EXPECT_FALSE(extract_x509_validity_window(cert.get()).has_value());

    const auto before = utc_time(2026, 6, 12, 0, 0, 0);
    const auto after  = utc_time(2026, 6, 12, 1, 0, 0);
    EXPECT_FALSE(is_time_within_x509_validity_window(X509ValidityWindow{after, before}, before));
}

TEST(X509DigestTest, Sha256ReturnsCertificateDigest) {
    auto key  = test::generate_key();
    auto cert = test::create_self_signed_cert("digest.example.com", key.get());

    const auto digest = sha256_of_x509(cert.get());
    EXPECT_EQ(digest.size(), 32U);
}

}  // namespace intel::dcap::poe::shared
