/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/annotated_serializer.h"
#include "constants.h"
#include "utils.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

using OrderedJson = nlohmann::ordered_json;

constexpr std::string_view PIID_16_MIXED = "aAbBcCdDeEfF00112233445566778899";
constexpr std::string_view PIID_16_UPPER = "AABBCCDDEEFF00112233445566778899";
constexpr std::string_view PIID_32_MIXED = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

constexpr std::string_view LEAF_PEM = "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n";
constexpr std::string_view ROOT_PEM = "-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n";

std::chrono::system_clock::time_point utc(int year, unsigned month, unsigned day, int hour, int minute, int second) {
    return std::chrono::sys_days{std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}} +
           std::chrono::hours{hour} + std::chrono::minutes{minute} + std::chrono::seconds{second};
}

OrderedJson parse_serialized(const std::vector<std::byte>& serialized) {
    return OrderedJson::parse(shared::bytes_as_string(std::span<const std::byte>{serialized}));
}

void expect_exact_json(std::span<const std::byte> actual, std::string_view expected) {
    EXPECT_EQ(shared::bytes_as_string(actual), expected);
}

std::string generated_device_id(std::size_t value, std::string_view alphabet) {
    std::string id(32, '0');
    for (std::size_t digit = id.size(); digit != 0; --digit) {
        id[digit - 1] = alphabet[value & 0x0fU];
        value >>= 4U;
    }
    return id;
}

}  // namespace

TEST(AnnotatedPlatformIdentifiersSerializerTest, VerifiedIdentifiersUseCanonicalJsonAndPrependAnnotation) {
    OrderedJson nested_label = OrderedJson::object();
    nested_label["label"]    = "ordinary";

    OrderedJson nested = OrderedJson::object();
    nested["values"]   = OrderedJson::array({1, true, nullptr, nested_label});

    OrderedJson extra_fields = OrderedJson::object();
    extra_fields["nested"]   = nested;
    extra_fields["escaped"]  = "quote \" slash \\ line\nfeed";

    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse(PIID_16_MIXED),
                                                       std::vector<DeviceId>{
                                                           DeviceId::parse("00112233445566778899aAbBcCdDeEfF"),
                                                           DeviceId::parse("fFeEdDcCbBaA99887766554433221100"),
                                                       },
                                                       extra_fields);

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kVerified,
            utc(2026, 9, 1, 12, 0, 0),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kNotApplicable,
                    SourceAuthenticityMechanism::kNone,
                    RevocationStatus::kNotApplicable,
                    std::nullopt,
                    std::nullopt,
                },
                OwnershipCheck{CheckOutcome::kPass, OwnershipMechanism::kFile},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "00112233445566778899AABBCCDDEEFF",
    "FFEEDDCCBBAA99887766554433221100"
  ],
  "deviceIdProvenanceVerification": {
    "result": "verified",
    "verifiedAt": "2026-09-01T12:00:00Z",
    "checks": {
      "sourceAuthenticity": {
        "outcome": "not-applicable",
        "mechanism": "none",
        "revocation": "not-applicable"
      },
      "ownership": {
        "outcome": "pass",
        "mechanism": "file"
      }
    }
  },
  "nested": {
    "values": [
      1,
      true,
      null,
      {
        "label": "ordinary"
      }
    ]
  },
  "escaped": "quote \" slash \\ line\nfeed"
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(AnnotatedPlatformIdentifiersSerializerTest, RejectedIdentifiersUseCanonicalJsonWithScriptFailure) {
    const auto identifiers = make_platform_identifiers(
        PlatformInstanceId::parse(PIID_32_MIXED),
        std::vector<DeviceId>{DeviceId::parse("13579bDf2468aCE00123456789aBcDeF")}, OrderedJson::object());

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kRejected,
            utc(2026, 9, 1, 12, 0, 1),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kNotApplicable,
                    SourceAuthenticityMechanism::kNone,
                    RevocationStatus::kNotApplicable,
                    std::nullopt,
                    std::nullopt,
                },
                OwnershipCheck{CheckOutcome::kFail, OwnershipMechanism::kScript},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
  "deviceIds": [
    "13579BDF2468ACE00123456789ABCDEF"
  ],
  "deviceIdProvenanceVerification": {
    "result": "rejected",
    "verifiedAt": "2026-09-01T12:00:01Z",
    "checks": {
      "sourceAuthenticity": {
        "outcome": "not-applicable",
        "mechanism": "none",
        "revocation": "not-applicable"
      },
      "ownership": {
        "outcome": "fail",
        "mechanism": "script"
      }
    }
  }
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(AnnotatedPlatformIdentifiersSerializerTest,
     RejectedAnnotationOverridesCallerAnnotationAndPreservesOtherExtraFields) {
    OrderedJson caller_annotation   = OrderedJson::object();
    caller_annotation["result"]     = "verified";
    caller_annotation["callerOnly"] = true;

    OrderedJson extra_fields                       = OrderedJson::object();
    extra_fields["deviceIdProvenanceVerification"] = caller_annotation;
    extra_fields["unrelated"]                      = "preserved";

    const auto identifiers = make_platform_identifiers(
        PlatformInstanceId::parse(PIID_32_MIXED),
        std::vector<DeviceId>{DeviceId::parse("13579bDf2468aCE00123456789aBcDeF")}, std::move(extra_fields));

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kRejected,
            utc(2026, 9, 1, 12, 0, 1),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kNotApplicable,
                    SourceAuthenticityMechanism::kNone,
                    RevocationStatus::kNotApplicable,
                    std::nullopt,
                    std::nullopt,
                },
                OwnershipCheck{CheckOutcome::kFail, OwnershipMechanism::kScript},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const auto output = parse_serialized(serialized);
    ASSERT_TRUE(output.contains("deviceIdProvenanceVerification"));
    const OrderedJson expected_annotation = OrderedJson::parse(R"json({
  "result": "rejected",
  "verifiedAt": "2026-09-01T12:00:01Z",
  "checks": {
    "sourceAuthenticity": {
      "outcome": "not-applicable",
      "mechanism": "none",
      "revocation": "not-applicable"
    },
    "ownership": {
      "outcome": "fail",
      "mechanism": "script"
    }
  }
})json");
    EXPECT_EQ(output.at("deviceIdProvenanceVerification"), expected_annotation);
    EXPECT_EQ(output.at("unrelated"), "preserved");
}

TEST(AnnotatedPlatformIdentifiersSerializerTest, VerifiedPcmIncludesOrderedChainAndAnchor) {
    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse(PIID_16_MIXED),
                                                       std::vector<DeviceId>{
                                                           DeviceId::parse("00112233445566778899aAbBcCdDeEfF"),
                                                           DeviceId::parse("fFeEdDcCbBaA99887766554433221100"),
                                                       },
                                                       OrderedJson::object());

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kVerified,
            utc(2026, 9, 2, 8, 9, 10),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kPass,
                    SourceAuthenticityMechanism::kPcmSignature,
                    RevocationStatus::kManual,
                    std::optional<std::string>{std::string{LEAF_PEM} + std::string{ROOT_PEM}},
                    std::optional<bool>{true},
                },
                OwnershipCheck{CheckOutcome::kPass, OwnershipMechanism::kScript},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "00112233445566778899AABBCCDDEEFF",
    "FFEEDDCCBBAA99887766554433221100"
  ],
  "deviceIdProvenanceVerification": {
    "result": "verified",
    "verifiedAt": "2026-09-02T08:09:10Z",
    "checks": {
      "sourceAuthenticity": {
        "outcome": "pass",
        "mechanism": "pcm-signature",
        "revocation": "manual",
        "certChainAnchorVerified": true,
        "signingCertChainPem": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n"
      },
      "ownership": {
        "outcome": "pass",
        "mechanism": "script"
      }
    }
  }
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(AnnotatedPlatformIdentifiersSerializerTest, RejectedPcmPreservesUnanchoredSourceAndFileFailure) {
    const auto identifiers = make_platform_identifiers(
        PlatformInstanceId::parse(PIID_16_MIXED),
        std::vector<DeviceId>{DeviceId::parse("13579bDf2468aCE00123456789aBcDeF")}, OrderedJson::object());

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kRejected,
            utc(2026, 9, 2, 8, 9, 11),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kPass,
                    SourceAuthenticityMechanism::kPcmSignature,
                    RevocationStatus::kManual,
                    std::optional<std::string>{std::string{LEAF_PEM} + std::string{ROOT_PEM}},
                    std::optional<bool>{false},
                },
                OwnershipCheck{CheckOutcome::kFail, OwnershipMechanism::kFile},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "13579BDF2468ACE00123456789ABCDEF"
  ],
  "deviceIdProvenanceVerification": {
    "result": "rejected",
    "verifiedAt": "2026-09-02T08:09:11Z",
    "checks": {
      "sourceAuthenticity": {
        "outcome": "pass",
        "mechanism": "pcm-signature",
        "revocation": "manual",
        "certChainAnchorVerified": false,
        "signingCertChainPem": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n"
      },
      "ownership": {
        "outcome": "fail",
        "mechanism": "file"
      }
    }
  }
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(AnnotatedPlatformIdentifiersSerializerTest, UnverifiedPcmUsesSkippedOwnership) {
    const auto identifiers = make_platform_identifiers(
        PlatformInstanceId::parse(PIID_16_MIXED),
        std::vector<DeviceId>{DeviceId::parse("00112233445566778899aAbBcCdDeEfF")}, OrderedJson::object());

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kUnverified,
            utc(2026, 9, 2, 8, 9, 12),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kPass,
                    SourceAuthenticityMechanism::kPcmSignature,
                    RevocationStatus::kManual,
                    std::optional<std::string>{std::string{LEAF_PEM} + std::string{ROOT_PEM}},
                    std::optional<bool>{false},
                },
                OwnershipCheck{CheckOutcome::kSkipped, OwnershipMechanism::kNone},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "00112233445566778899AABBCCDDEEFF"
  ],
  "deviceIdProvenanceVerification": {
    "result": "unverified",
    "verifiedAt": "2026-09-02T08:09:12Z",
    "checks": {
      "sourceAuthenticity": {
        "outcome": "pass",
        "mechanism": "pcm-signature",
        "revocation": "manual",
        "certChainAnchorVerified": false,
        "signingCertChainPem": "-----BEGIN CERTIFICATE-----\nleaf\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nroot\n-----END CERTIFICATE-----\n"
      },
      "ownership": {
        "outcome": "skipped",
        "mechanism": "none"
      }
    }
  }
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(AnnotatedPlatformIdentifiersSerializerTest, MaximumDeviceIdCountPreservesOrderAndAnnotation) {
    constexpr std::string_view LOWER_HEX = "0123456789abcdef";
    constexpr std::string_view UPPER_HEX = "0123456789ABCDEF";

    std::vector<DeviceId> device_ids;
    device_ids.reserve(PlatformIdentifiers::MAX_DEVICE_IDS);
    for (std::size_t index = 0; index < PlatformIdentifiers::MAX_DEVICE_IDS; ++index) {
        const auto value = PlatformIdentifiers::MAX_DEVICE_IDS - 1 - index;
        device_ids.push_back(DeviceId::parse(generated_device_id(value, LOWER_HEX)));
    }

    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse(PIID_16_UPPER), std::move(device_ids),
                                                       OrderedJson::object());

    const AnnotatedPlatformIdentifiers annotated{
        identifiers,
        ProvenanceVerification{
            ProvenanceVerificationResult::kVerified,
            utc(2026, 9, 3, 1, 2, 3),
            ProvenanceChecks{
                SourceAuthenticityCheck{
                    CheckOutcome::kNotApplicable,
                    SourceAuthenticityMechanism::kNone,
                    RevocationStatus::kNotApplicable,
                    std::nullopt,
                    std::nullopt,
                },
                OwnershipCheck{CheckOutcome::kPass, OwnershipMechanism::kFile},
            },
        },
    };

    std::vector<std::byte> serialized;
    ASSERT_NO_THROW(serialized = serialize_annotated_platform_identifiers(annotated));

    const auto output = parse_serialized(serialized);
    ASSERT_TRUE(output.is_object());
    ASSERT_TRUE(output.contains("deviceIds"));
    ASSERT_TRUE(output.at("deviceIds").is_array());
    ASSERT_EQ(output.at("deviceIds").size(), PlatformIdentifiers::MAX_DEVICE_IDS);
    EXPECT_EQ(output.at("platformInstanceId"), PIID_16_UPPER);

    for (std::size_t index = 0; index < PlatformIdentifiers::MAX_DEVICE_IDS; ++index) {
        const auto value = PlatformIdentifiers::MAX_DEVICE_IDS - 1 - index;
        ASSERT_TRUE(output.at("deviceIds").at(index).is_string());
        EXPECT_EQ(output.at("deviceIds").at(index).get<std::string>(), generated_device_id(value, UPPER_HEX));
    }

    ASSERT_TRUE(output.contains("deviceIdProvenanceVerification"));
    ASSERT_TRUE(output.at("deviceIdProvenanceVerification").is_object());
    EXPECT_EQ(output.at("deviceIdProvenanceVerification").at("result"), "verified");
}

}  // namespace intel::dcap::poe::gen
