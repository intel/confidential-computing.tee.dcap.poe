/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/source_authenticity_verifier.h"

#include "cose_utils.h"
#include "file_utils.h"
#include "temp_dir.h"
#include "test_data_loader.h"
#include "test_openssl_utils.h"
#include "utils.h"

#include <gtest/gtest.h>

#include <openssl/evp.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

constexpr std::size_t SIGNATURE_COMPONENT_SIZE = 48;
constexpr std::size_t RAW_SIGNATURE_SIZE       = 2 * SIGNATURE_COMPONENT_SIZE;
constexpr std::size_t RAW_SIGNATURE_HEX_SIZE    = 2 * RAW_SIGNATURE_SIZE;
constexpr std::size_t TRUST_ANCHOR_LIMIT       = 20U * 1024U * 1024U;

constexpr std::string_view PIID     = "AABBCCDDEEFF00112233445566778899";
constexpr std::string_view DEVICE_ID = "00112233445566778899AABBCCDDEEFF";

std::chrono::sys_seconds utc_seconds(int year, unsigned month, unsigned day, int hour, int minute, int second) {
    const auto date =
        std::chrono::sys_days{std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}};
    return std::chrono::sys_seconds{date.time_since_epoch() + std::chrono::hours{hour} + std::chrono::minutes{minute} +
                                    std::chrono::seconds{second}};
}

const std::chrono::sys_seconds EVALUATION_TIME       = utc_seconds(2026, 6, 1, 12, 0, 0);
const std::chrono::sys_seconds DEFAULT_PCM_ISSUE      = utc_seconds(2026, 1, 1, 0, 0, 0);
const std::chrono::sys_seconds DEFAULT_PCM_NEXT       = utc_seconds(2026, 12, 31, 23, 59, 59);
const std::chrono::sys_seconds PCM_ISSUE_BOUNDARY_TIME = EVALUATION_TIME;
const std::chrono::sys_seconds PCM_ISSUE_BOUNDARY_NEXT = utc_seconds(2026, 6, 1, 13, 0, 0);
const std::chrono::sys_seconds PCM_NEXT_BOUNDARY_ISSUE = utc_seconds(2026, 6, 1, 11, 59, 59);
const std::chrono::sys_seconds PCM_NEXT_BOUNDARY_TIME  = EVALUATION_TIME;
const std::chrono::sys_seconds REVERSED_PCM_ISSUE     = EVALUATION_TIME;
const std::chrono::sys_seconds REVERSED_PCM_NEXT      = utc_seconds(2026, 6, 1, 11, 0, 0);

constexpr std::string_view DEFAULT_BODY  = "pcm.authenticity.body.default.json";
constexpr std::string_view ISSUE_BODY    = "pcm.authenticity.body.issue_boundary.json";
constexpr std::string_view NEXT_BODY     = "pcm.authenticity.body.next_boundary.json";
constexpr std::string_view REVERSED_BODY = "pcm.authenticity.body.reversed.json";

constexpr std::string_view DEFAULT_LEAF_SIGNATURE = "pcm.authenticity.signature.default.leaf_p384.hex";
constexpr std::string_view ROOT_SIGNATURE        = "pcm.authenticity.signature.default.root_p384.hex";
constexpr std::string_view ISSUE_SIGNATURE       = "pcm.authenticity.signature.issue_boundary.leaf_p384.hex";
constexpr std::string_view NEXT_SIGNATURE        = "pcm.authenticity.signature.next_boundary.leaf_p384.hex";
constexpr std::string_view REVERSED_SIGNATURE    = "pcm.authenticity.signature.reversed.leaf_p384.hex";

constexpr std::string_view ALTERNATE_ANCHOR = "cert.authenticity.anchor.alternate.p384.pem";
constexpr std::string_view DIFFERENT_ANCHOR = "cert.authenticity.anchor.different_key.p384.pem";

std::string encode_base64(const std::vector<std::byte>& bytes) {
    const auto encoded_size = 4U * ((bytes.size() + 2U) / 3U);
    std::string encoded(encoded_size, '\0');
    const int actual_size =
        EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),
                        reinterpret_cast<const unsigned char*>(bytes.data()), static_cast<int>(bytes.size()));
    if (actual_size != static_cast<int>(encoded_size)) {
        throw std::runtime_error("unexpected Base64 certificate length");
    }
    return encoded;
}

std::vector<std::string> encode_chain(std::initializer_list<X509*> certificates) {
    std::vector<std::string> encoded;
    encoded.reserve(certificates.size());
    for (X509* certificate : certificates) {
        encoded.push_back(encode_base64(test::cert_to_der(certificate)));
    }
    return encoded;
}

EvpPkeyPtr make_p384_key() {
    EvpPkeyPtr key{EVP_EC_gen("P-384")};
    if (!key) throw std::runtime_error("EVP_EC_gen(P-384) failed");
    return key;
}

ParsedPcm make_signed_pcm(EVP_PKEY* signing_key, std::vector<std::string> chain) {
    const auto body          = test::load_test_data(DEFAULT_BODY);
    const auto raw_signature = sign_ecdsa_es384_raw(signing_key, shared::to_uint8_bytes(body));
    return ParsedPcm{
        PlatformInstanceId::parse(PIID),
        std::vector<DeviceId>{DeviceId::parse(DEVICE_ID)},
        DEFAULT_PCM_ISSUE,
        DEFAULT_PCM_NEXT,
        body,
        shared::bytes_to_hex(std::as_bytes(std::span<const std::uint8_t>{raw_signature})),
        std::move(chain),
    };
}

constexpr long GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET = -3600L * 24L * 30L;
constexpr long GENERATED_CERTIFICATE_NOT_AFTER_OFFSET  = 3600L * 24L * 30L;

struct GeneratedPcmChain {
    ParsedPcm pcm;
    shared::X509Ptr root;
};

GeneratedPcmChain make_generated_pcm_chain(bool root_is_ca) {
    auto root_key = make_p384_key();
    auto root =
        test::create_self_signed_cert("PoE Root", root_key.get(), root_is_ca, GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET,
                                      GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    auto leaf_key = make_p384_key();
    auto leaf =
        test::create_signed_cert("PoE Leaf", leaf_key.get(), root.get(), root_key.get(), false,
                                 GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET, GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    auto pcm = make_signed_pcm(leaf_key.get(), encode_chain({leaf.get(), root.get()}));
    return {std::move(pcm), std::move(root)};
}

ParsedPcm with_chain(const ParsedPcm& pcm, std::vector<std::string> chain) {
    ParsedPcm result                = pcm;
    result.issuer_certificate_chain = std::move(chain);
    return result;
}

ParsedPcm with_signature(const ParsedPcm& pcm, std::string signature) {
    ParsedPcm result     = pcm;
    result.signature_hex = std::move(signature);
    return result;
}

std::chrono::system_clock::time_point one_tick_after(const std::chrono::sys_seconds boundary) {
    return std::chrono::system_clock::time_point{boundary.time_since_epoch()} + std::chrono::system_clock::duration{1};
}

std::optional<SourceAuthenticityResult> expect_success(const ParsedPcm& pcm,
                                                       const std::optional<std::filesystem::path>& anchor,
                                                       const std::chrono::system_clock::time_point time) {
    try {
        return authenticate_pcm_source(pcm, anchor, time);
    } catch (const std::exception& error) {
        ADD_FAILURE() << "unexpected authentication failure: " << error.what();
    } catch (...) {
        ADD_FAILURE() << "unexpected non-standard authentication failure";
    }
    return std::nullopt;
}

std::string expect_input_failure(const ParsedPcm& pcm, const std::optional<std::filesystem::path>& anchor,
                                 const std::chrono::system_clock::time_point time) {
    try {
        (void)authenticate_pcm_source(pcm, anchor, time);
        ADD_FAILURE() << "expected SourceAuthenticityError";
    } catch (const SourceAuthenticityError& error) {
        EXPECT_EQ(error.exit_code(), ExitCode::Input);
        EXPECT_FALSE(std::string{error.what()}.empty());
        return error.what();
    } catch (const std::exception& error) {
        ADD_FAILURE() << "expected SourceAuthenticityError, got another exception: " << error.what();
    } catch (...) {
        ADD_FAILURE() << "expected SourceAuthenticityError, got a non-standard exception";
    }
    return {};
}

class SourceAuthenticityVerifierTest : public ::testing::Test {
protected:
    test::TempDir temp_dir;

    ParsedPcm create_pcm(std::vector<std::string> issuer_certificate_chain, std::string_view body_file = DEFAULT_BODY,
                         std::string_view signature_file      = DEFAULT_LEAF_SIGNATURE,
                         std::chrono::sys_seconds issue_date  = DEFAULT_PCM_ISSUE,
                         std::chrono::sys_seconds next_update = DEFAULT_PCM_NEXT) const {
        return ParsedPcm{
            PlatformInstanceId::parse(PIID),
            std::vector<DeviceId>{DeviceId::parse(DEVICE_ID)},
            issue_date,
            next_update,
            test::load_test_data(body_file),
            test::load_test_data_lines(signature_file).at(0),
            std::move(issuer_certificate_chain),
        };
    }
};

}  // namespace

TEST_F(SourceAuthenticityVerifierTest, ValidUnanchoredIntermediateChain_ReturnsExactLeafFirstPemOrder) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->signing_cert_chain_pem, shared::bytes_as_string(test::load_test_data(
                                                  "pcm.authenticity.valid.leaf_intermediate_root.expected.pem")));
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, ValidUnanchoredLeafRootChain_ReturnsExactLeafFirstPemOrder) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto result       = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->signing_cert_chain_pem,
              shared::bytes_as_string(test::load_test_data("pcm.authenticity.valid.leaf_root.expected.pem")));
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, ValidAnchoredChainWithAlternateRoot_ReturnsTrue) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto anchor_file  = temp_dir / "alternate-anchor.pem";
    test::copy_test_data(ALTERNATE_ANCHOR, anchor_file);

    const auto result = expect_success(fixture, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->signing_cert_chain_pem,
              shared::bytes_as_string(test::load_test_data("pcm.authenticity.valid.leaf_root.expected.pem")));
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, ValidAnchoredIntermediateChain_ReturnsTrue) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    const auto anchor_file = temp_dir / "root-anchor.pem";
    test::copy_test_data("cert.authenticity.anchor.root.p384.pem", anchor_file);

    const auto result = expect_success(fixture, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, RawEs384MixedCaseWithLeadingZero_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    ASSERT_EQ(fixture.signature_hex.size(), RAW_SIGNATURE_HEX_SIZE);
    ASSERT_EQ(fixture.signature_hex.substr(0, 2), "00");
    auto signature = fixture.signature_hex;
    for (std::size_t index = 0; index + 1U < signature.size(); index += 4U) {
        for (std::size_t offset = index; offset < index + 2U; ++offset) {
            if (signature[offset] >= 'a' && signature[offset] <= 'f') {
                signature[offset] = static_cast<char>(signature[offset] - ('a' - 'A'));
            }
        }
    }
    const auto pcm = with_signature(fixture, std::move(signature));

    const auto result = expect_success(pcm, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, PcmTimeAtIssueDate_IsAccepted) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.pcm_issue_boundary.chain.b64"), ISSUE_BODY,
                   ISSUE_SIGNATURE, PCM_ISSUE_BOUNDARY_TIME, PCM_ISSUE_BOUNDARY_NEXT);
    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, PcmTimeAtNextUpdate_IsAccepted) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.pcm_next_boundary.chain.b64"), NEXT_BODY,
                   NEXT_SIGNATURE, PCM_NEXT_BOUNDARY_ISSUE, PCM_NEXT_BOUNDARY_TIME);
    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, CertificateTimeAtBothBoundaries_IsAccepted) {
    const ParsedPcm fixture  = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.cert_boundary.chain.b64"));
    const auto at_not_before = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(at_not_before.has_value());
    const auto at_not_after = expect_success(fixture, std::nullopt, EVALUATION_TIME + std::chrono::hours{1});
    ASSERT_TRUE(at_not_after.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, FractionalCertificateTimeAfterNotAfter_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.cert_boundary.chain.b64"));
    expect_input_failure(fixture, std::nullopt, one_tick_after(EVALUATION_TIME + std::chrono::hours{1}));
}

TEST_F(SourceAuthenticityVerifierTest, PcmTimeBeforeIssue_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.pcm_issue_boundary.chain.b64"), ISSUE_BODY,
                   ISSUE_SIGNATURE, PCM_ISSUE_BOUNDARY_TIME, PCM_ISSUE_BOUNDARY_NEXT);
    const std::string diagnostic =
        expect_input_failure(fixture, std::nullopt, EVALUATION_TIME - std::chrono::seconds{1});

    EXPECT_NE(diagnostic.find("evaluation time: 2026-06-01T11:59:59Z"), std::string::npos);
    EXPECT_NE(diagnostic.find("issueDate: 2026-06-01T12:00:00Z"), std::string::npos);
    EXPECT_NE(diagnostic.find("nextUpdate: 2026-06-01T13:00:00Z"), std::string::npos);
}

TEST_F(SourceAuthenticityVerifierTest, PcmTimeAfterNextUpdate_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.pcm_next_boundary.chain.b64"), NEXT_BODY,
                   NEXT_SIGNATURE, PCM_NEXT_BOUNDARY_ISSUE, PCM_NEXT_BOUNDARY_TIME);
    const std::string diagnostic =
        expect_input_failure(fixture, std::nullopt, EVALUATION_TIME + std::chrono::seconds{1});

    EXPECT_NE(diagnostic.find("evaluation time: 2026-06-01T12:00:01Z"), std::string::npos);
    EXPECT_NE(diagnostic.find("issueDate: 2026-06-01T11:59:59Z"), std::string::npos);
    EXPECT_NE(diagnostic.find("nextUpdate: 2026-06-01T12:00:00Z"), std::string::npos);
}

TEST_F(SourceAuthenticityVerifierTest, FractionalPcmTimeAfterNextUpdate_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.pcm_next_boundary.chain.b64"), NEXT_BODY,
                   NEXT_SIGNATURE, PCM_NEXT_BOUNDARY_ISSUE, PCM_NEXT_BOUNDARY_TIME);
    expect_input_failure(fixture, std::nullopt, one_tick_after(EVALUATION_TIME));
}

TEST_F(SourceAuthenticityVerifierTest, ReversedPcmValidityWindow_IsInputError) {
    const ParsedPcm fixture = create_pcm(
        test::load_test_data_lines("pcm.authenticity.invalid.pcm_reversed.chain.b64"), REVERSED_BODY,
        REVERSED_SIGNATURE, REVERSED_PCM_ISSUE, REVERSED_PCM_NEXT);
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, CertificateNotYetValid_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.cert_not_yet_valid.chain.b64"));
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, CertificateExpired_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.cert_expired.chain.b64"));
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, MalformedSignatureForms_AreInputErrors) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const std::vector<std::string> malformed{
        "",
        std::string(RAW_SIGNATURE_HEX_SIZE - 2U, 'a'),
        std::string(RAW_SIGNATURE_HEX_SIZE + 2U, 'a'),
        std::string(RAW_SIGNATURE_HEX_SIZE - 1U, 'a') + "g",
        "3045022100",
    };
    for (const auto& signature : malformed) {
        expect_input_failure(with_signature(fixture, signature), std::nullopt, EVALUATION_TIME);
    }
}

TEST_F(SourceAuthenticityVerifierTest, SignatureMismatch_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    auto signature          = fixture.signature_hex;
    if (signature.empty()) throw std::runtime_error("empty signature fixture");
    const char original = signature.back();
    signature.back()    = original == '0' ? '1' : '0';
    expect_input_failure(with_signature(fixture, std::move(signature)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, AlteredSignedBytes_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    auto altered_body       = fixture.signed_bytes;
    ASSERT_GT(altered_body.size(), 1U);
    altered_body[1] ^= std::byte{0x01};
    auto pcm         = fixture;
    pcm.signed_bytes = std::move(altered_body);
    expect_input_failure(pcm, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, InvalidSignatureComponents_AreInputErrors) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const std::vector<std::string> invalid_signatures{
        std::string(RAW_SIGNATURE_HEX_SIZE, '0'),
        std::string(RAW_SIGNATURE_HEX_SIZE / 2U, 'a') + std::string(RAW_SIGNATURE_HEX_SIZE / 2U, '0'),
        std::string(RAW_SIGNATURE_HEX_SIZE, 'f'),
    };
    for (const auto& signature : invalid_signatures) {
        expect_input_failure(with_signature(fixture, signature), std::nullopt, EVALUATION_TIME);
    }
}

TEST_F(SourceAuthenticityVerifierTest, WrongSigningKey_IsInputError) {
    const ParsedPcm fixture    = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto wrong_signature = test::load_test_data_lines(ROOT_SIGNATURE).at(0);
    expect_input_failure(with_signature(fixture, wrong_signature), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, P256SigningLeaf_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.leaf_p256.chain.b64"),
                                         DEFAULT_BODY, ROOT_SIGNATURE);
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, MalformedBase64ChainEntries_AreInputErrors) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const std::vector<std::string> malformed{"", "!not-base64!", "A", "====", "\n"};
    for (const auto& value : malformed) {
        auto chain    = fixture.issuer_certificate_chain;
        chain.front() = value;
        expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
    }
}

TEST_F(SourceAuthenticityVerifierTest, Base64ChainEntryWithMalformedDer_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    auto chain              = fixture.issuer_certificate_chain;
    chain.front()           = "AQID";
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, Base64ChainEntryWithTrailingDerBytes_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.leaf_root.trailing_der.chain.b64"));
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, Base64WhitespaceInsideLeaf_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    auto chain              = fixture.issuer_certificate_chain;
    chain.front().insert(chain.front().size() / 2U, 1U, '\n');
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, Base64MissingRequiredPaddingInIntermediate_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    auto chain                      = fixture.issuer_certificate_chain;
    const std::size_t first_padding = chain[1].find('=');
    if (first_padding == std::string_view::npos || first_padding == 0U) {
        throw std::runtime_error("Base64 fixture has no removable required padding");
    }
    chain[1] = chain[1].substr(0, first_padding);
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, Base64ExtraPaddingInRoot_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    auto chain = fixture.issuer_certificate_chain;
    chain.back().push_back('=');
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, Base64NonzeroPadBitsInLeaf_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    auto chain                      = fixture.issuer_certificate_chain;
    const std::size_t first_padding = chain.front().find('=');
    if (first_padding == std::string_view::npos || first_padding == 0U) {
        throw std::runtime_error("Base64 fixture has no pad bits");
    }
    const std::size_t padding_count = chain.front().size() - first_padding;
    if (padding_count != 1U && padding_count != 2U) {
        throw std::runtime_error("Base64 fixture has an unexpected padding length");
    }

    constexpr std::string_view ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const std::size_t value             = ALPHABET.find(chain.front()[first_padding - 1U]);
    const std::size_t mask              = padding_count == 1U ? 0x03U : 0x0FU;
    if (value == std::string_view::npos || (value & mask) != 0U || value + 1U >= ALPHABET.size()) {
        throw std::runtime_error("Base64 fixture has unexpected pad bits");
    }
    chain.front()[first_padding - 1U] = ALPHABET[value + 1U];
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, EmptyInlineChain_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    expect_input_failure(with_chain(fixture, {}), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, WrongOrderInlineChain_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    auto chain = fixture.issuer_certificate_chain;
    std::swap(chain.front(), chain.back());
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, DisconnectedInlineChain_IsInputError) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_intermediate_root.chain.b64"));
    const ParsedPcm leaf_root = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    auto chain                = fixture.issuer_certificate_chain;
    chain[1]                  = leaf_root.issuer_certificate_chain.back();
    expect_input_failure(with_chain(fixture, std::move(chain)), std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, UnauthenticatedInlineChain_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines(
        "pcm.authenticity.invalid.leaf_intermediate_root.unauthenticated_intermediate.chain.b64"));
    expect_input_failure(fixture, std::nullopt, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, NonSelfSignedTerminal_IsAcceptedWithoutImplicitAnchor) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines(
        "pcm.authenticity.invalid.leaf_intermediate_root.terminal_not_self_signed.chain.b64"));
    const auto result       = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, NonSelfSignedTerminal_PartialChainToExternalAnchor_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines(
        "pcm.authenticity.invalid.leaf_intermediate_root.terminal_not_self_signed.chain.b64"));
    const auto anchor_file  = temp_dir / "root-anchor.pem";
    test::copy_test_data("cert.authenticity.anchor.root.p384.pem", anchor_file);

    const auto result = expect_success(fixture, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, LeafWithoutDigitalSignature_IsAcceptedByInlineChecks) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.leaf_missing_digital_signature.chain.b64"));
    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, LeafWithCaTrue_IsAcceptedByInlineChecks) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.leaf_ca_true.chain.b64"));
    const auto result       = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, LeafWithoutBasicConstraints_IsAcceptedByInlineChecks) {
    const ParsedPcm fixture =
        create_pcm(test::load_test_data_lines("pcm.authenticity.invalid.leaf_missing_basic_constraints.chain.b64"));
    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
}

TEST_F(SourceAuthenticityVerifierTest, TerminalWithoutCaExtensions_IsAcceptedByInlineChecks) {
    const auto generated = make_generated_pcm_chain(false);
    const auto result    = expect_success(generated.pcm, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, TerminalWithoutCaExtensions_CannotBeAnExternalAnchor) {
    const auto generated = make_generated_pcm_chain(false);
    const auto root_pem  = shared::serialize_x509_pem(generated.root.get());
    ASSERT_TRUE(root_pem.has_value());

    const auto anchor_file = temp_dir / "extensionless-anchor.pem";
    shared::write_file(anchor_file, *root_pem);
    expect_input_failure(generated.pcm, anchor_file, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, CaTerminal_IsAcceptedAsAnExternalAnchor) {
    const auto generated = make_generated_pcm_chain(true);
    const auto root_pem  = shared::serialize_x509_pem(generated.root.get());
    ASSERT_TRUE(root_pem.has_value());

    const auto anchor_file = temp_dir / "ca-anchor.pem";
    shared::write_file(anchor_file, *root_pem);
    const auto result = expect_success(generated.pcm, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, IntermediateWithoutCaConstraints_IsAcceptedByInlineEdgeValidation) {
    auto root_key = make_p384_key();
    auto root = test::create_self_signed_cert(
        "PoE Root", root_key.get(), true, GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET,
        GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    auto intermediate_key = make_p384_key();
    auto intermediate =
        test::create_signed_cert("PoE Intermediate", intermediate_key.get(), root.get(), root_key.get(), false,
                                 GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET,
                                 GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    auto leaf_key = make_p384_key();
    auto leaf = test::create_signed_cert("PoE Leaf", leaf_key.get(), intermediate.get(), intermediate_key.get(), false,
                                         GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET,
                                         GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    const ParsedPcm fixture =
        make_signed_pcm(leaf_key.get(), encode_chain({leaf.get(), intermediate.get(), root.get()}));

    const auto result = expect_success(fixture, std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, LeafOnlyUnanchoredChain_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto result =
        expect_success(with_chain(fixture, {fixture.issuer_certificate_chain.front()}), std::nullopt, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->signing_cert_chain_pem.empty());
    EXPECT_FALSE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, LeafOnlyChainWithExternalAnchor_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto leaf_only    = with_chain(fixture, {fixture.issuer_certificate_chain.front()});
    const auto anchor_file  = temp_dir / "root-anchor.pem";
    test::copy_test_data("cert.authenticity.anchor.root.p384.pem", anchor_file);

    const auto result = expect_success(leaf_only, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_FALSE(result->signing_cert_chain_pem.empty());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, MissingAnchorFile_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto missing      = temp_dir / "missing-anchor.pem";
    expect_input_failure(fixture, missing, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, EmptyAnchorFile_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto empty        = temp_dir / "empty-anchor.pem";
    shared::write_file(empty, "");
    expect_input_failure(fixture, empty, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, MalformedAnchorFile_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto malformed    = temp_dir / "malformed-anchor.pem";
    shared::write_file(malformed, "not a PEM certificate\n");
    expect_input_failure(fixture, malformed, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, DirectoryAnchor_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    expect_input_failure(fixture, temp_dir.path(), EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, FingerprintLookingAnchorNames_AreLoadedAsPaths) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const std::vector<std::string> names{
        std::string(96, '0'),
        "fingerprint:" + std::string(96, '0'),
        "sha384:" + std::string(96, '0'),
    };
    for (const auto& name : names) {
        const auto anchor_file = temp_dir / name;
        test::copy_test_data(ALTERNATE_ANCHOR, anchor_file);

        const auto result = expect_success(fixture, anchor_file, EVALUATION_TIME);
        ASSERT_TRUE(result.has_value()) << name;
        EXPECT_TRUE(result->cert_chain_anchor_verified) << name;
    }
}

TEST_F(SourceAuthenticityVerifierTest, OversizedAnchorFile_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto oversized    = temp_dir / "oversized-anchor.pem";
    shared::write_file(oversized, std::string(TRUST_ANCHOR_LIMIT + 1U, 'x'));
    expect_input_failure(fixture, oversized, EVALUATION_TIME);
}

TEST_F(SourceAuthenticityVerifierTest, AnchorBundleWithSuitableCertificateFirst_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto multiple     = temp_dir / "multiple-anchor.pem";
    const std::string different{shared::bytes_as_string(test::load_test_data(DIFFERENT_ANCHOR))};
    const std::string root{shared::bytes_as_string(test::load_test_data("cert.authenticity.anchor.root.p384.pem"))};
    shared::write_file(multiple, root + different);

    const auto result = expect_success(fixture, multiple, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result->signing_cert_chain_pem,
              shared::bytes_as_string(test::load_test_data("pcm.authenticity.valid.leaf_root.expected.pem")));
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, AnchorBundleWithDuplicateMatchingCertificate_IsAccepted) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const std::string root{shared::bytes_as_string(test::load_test_data("cert.authenticity.anchor.root.p384.pem"))};
    const auto duplicate = temp_dir / "duplicate-anchor.pem";
    shared::write_file(duplicate, root + root);

    const auto result = expect_success(fixture, duplicate, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, AnchorBundleWithExpiredMatchingCertificate_IsFiltered) {
    auto root_key     = make_p384_key();
    auto expired_root = test::create_self_signed_cert("PoE Root", root_key.get(), true,
                                                      GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET, -3600L * 24L * 13L);
    auto valid_root =
        test::create_self_signed_cert("PoE Root", root_key.get(), true, GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET,
                                      GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    auto leaf_key = make_p384_key();
    auto leaf =
        test::create_signed_cert("PoE Leaf", leaf_key.get(), valid_root.get(), root_key.get(), false,
                                 GENERATED_CERTIFICATE_NOT_BEFORE_OFFSET, GENERATED_CERTIFICATE_NOT_AFTER_OFFSET);
    const ParsedPcm fixture = make_signed_pcm(leaf_key.get(), encode_chain({leaf.get(), valid_root.get()}));

    const auto expired_pem = shared::serialize_x509_pem(expired_root.get());
    const auto valid_pem   = shared::serialize_x509_pem(valid_root.get());
    ASSERT_TRUE(expired_pem.has_value());
    ASSERT_TRUE(valid_pem.has_value());

    const auto expired_anchor_file = temp_dir / "expired-anchor.pem";
    shared::write_file(expired_anchor_file, *expired_pem);
    expect_input_failure(fixture, expired_anchor_file, EVALUATION_TIME);

    const auto anchor_file = temp_dir / "expired-and-valid-anchors.pem";
    shared::write_file(anchor_file, *expired_pem + *valid_pem);
    const auto result = expect_success(fixture, anchor_file, EVALUATION_TIME);
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->cert_chain_anchor_verified);
}

TEST_F(SourceAuthenticityVerifierTest, AnchorWithDifferentRootKey_IsInputError) {
    const ParsedPcm fixture = create_pcm(test::load_test_data_lines("pcm.authenticity.valid.leaf_root.chain.b64"));
    const auto anchor_file  = temp_dir / "different-anchor.pem";
    test::copy_test_data(DIFFERENT_ANCHOR, anchor_file);
    expect_input_failure(fixture, anchor_file, EVALUATION_TIME);
}

}  // namespace intel::dcap::poe::gen
