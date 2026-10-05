/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_identifiers/serializer.h"
#include "utils.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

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

constexpr std::string_view PIID_16_UPPER = "AABBCCDDEEFF00112233445566778899";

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

TEST(PlatformIdentifiersSerializerTest, PiidOnlyUsesCanonicalPrettyJson) {
    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse("aAbBcCdDeEfF00112233445566778899"),
                                                       std::nullopt, OrderedJson::object());

    const auto serialized      = serialize_platform_identifiers(identifiers);
    const std::string expected = "{\n"
                                 "  \"syntaxVersion\": 1,\n"
                                 "  \"platformInstanceId\": \"AABBCCDDEEFF00112233445566778899\"\n"
                                 "}\n";

    expect_exact_json(serialized, expected);
}

TEST(PlatformIdentifiersSerializerTest, MappingUsesCanonicalPrettyJsonAndSourceDeviceOrder) {
    const auto identifiers = make_platform_identifiers(
        PlatformInstanceId::parse("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"),
        std::vector<DeviceId>{
            DeviceId::parse("00112233445566778899aAbBcCdDeEfF"),
            DeviceId::parse("fFeEdDcCbBaA99887766554433221100"),
            DeviceId::parse("13579bDf2468aCE00123456789aBcDeF"),
        },
        OrderedJson::object());

    const auto serialized      = serialize_platform_identifiers(identifiers);
    const std::string expected = "{\n"
                                 "  \"syntaxVersion\": 1,\n"
                                 "  \"platformInstanceId\": \"000102030405060708090A0B0C0D0E0F"
                                 "101112131415161718191A1B1C1D1E1F\",\n"
                                 "  \"deviceIds\": [\n"
                                 "    \"00112233445566778899AABBCCDDEEFF\",\n"
                                 "    \"FFEEDDCCBBAA99887766554433221100\",\n"
                                 "    \"13579BDF2468ACE00123456789ABCDEF\"\n"
                                 "  ]\n"
                                 "}\n";

    expect_exact_json(serialized, expected);
}

TEST(PlatformIdentifiersSerializerTest, ExtensionsFollowKnownFieldsAndRetainEscapedValues) {
    OrderedJson opaque_before_label = OrderedJson::object();
    opaque_before_label["label"]    = "value";

    OrderedJson opaque_before = OrderedJson::object();
    opaque_before["nested"]   = OrderedJson::array({1, true, nullptr, opaque_before_label});

    OrderedJson opaque_middle = OrderedJson::object();
    opaque_middle["answer"]   = 42;
    opaque_middle["items"]    = OrderedJson::array({"a", false});

    OrderedJson device_id_provenance_verification = OrderedJson::object();
    device_id_provenance_verification["result"]   = "verified";

    OrderedJson checks                          = OrderedJson::object();
    checks["source"]                            = "ok";
    device_id_provenance_verification["checks"] = checks;

    OrderedJson verification_result = OrderedJson::object();
    verification_result["accepted"] = true;
    verification_result["details"]  = OrderedJson::array({"x", 2});

    OrderedJson extra_fields                       = OrderedJson::object();
    extra_fields["opaqueBefore"]                   = opaque_before;
    extra_fields["opaqueMiddle"]                   = opaque_middle;
    extra_fields["deviceIdProvenanceVerification"] = device_id_provenance_verification;
    extra_fields["trusted"]                        = true;
    extra_fields["verificationResult"]             = verification_result;
    extra_fields["pcmVerified"]                    = nullptr;
    extra_fields["escaped"]                        = "quote \" slash \\ line\nfeed";
    extra_fields["nothing"]                        = nullptr;

    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse("aAbBcCdDeEfF00112233445566778899"),
                                                       std::vector<DeviceId>{
                                                           DeviceId::parse("00112233445566778899aabbccddeeff"),
                                                           DeviceId::parse("fFeEdDcCbBaA99887766554433221100"),
                                                           DeviceId::parse("13579bDf2468aCE00123456789aBcDeF"),
                                                       },
                                                       extra_fields);

    const auto serialized      = serialize_platform_identifiers(identifiers);
    const std::string expected = R"json({
  "syntaxVersion": 1,
  "platformInstanceId": "AABBCCDDEEFF00112233445566778899",
  "deviceIds": [
    "00112233445566778899AABBCCDDEEFF",
    "FFEEDDCCBBAA99887766554433221100",
    "13579BDF2468ACE00123456789ABCDEF"
  ],
  "opaqueBefore": {
    "nested": [
      1,
      true,
      null,
      {
        "label": "value"
      }
    ]
  },
  "opaqueMiddle": {
    "answer": 42,
    "items": [
      "a",
      false
    ]
  },
  "deviceIdProvenanceVerification": {
    "result": "verified",
    "checks": {
      "source": "ok"
    }
  },
  "trusted": true,
  "verificationResult": {
    "accepted": true,
    "details": [
      "x",
      2
    ]
  },
  "pcmVerified": null,
  "escaped": "quote \" slash \\ line\nfeed",
  "nothing": null
})json"
                                 "\n";

    expect_exact_json(serialized, expected);
}

TEST(PlatformIdentifiersSerializerTest, MaximumDeviceIdCountIsCompleteAndOrdered) {
    constexpr std::string_view lower_hex = "0123456789abcdef";

    std::vector<DeviceId> device_ids;
    device_ids.reserve(PlatformIdentifiers::MAX_DEVICE_IDS);
    for (std::size_t index = 0; index < PlatformIdentifiers::MAX_DEVICE_IDS; ++index) {
        device_ids.push_back(DeviceId::parse(generated_device_id(index, lower_hex)));
    }

    const auto identifiers = make_platform_identifiers(PlatformInstanceId::parse(PIID_16_UPPER), std::move(device_ids),
                                                       OrderedJson::object());

    const auto serialized = serialize_platform_identifiers(identifiers);
    const auto output     = parse_serialized(serialized);

    ASSERT_TRUE(output.is_object());
    ASSERT_TRUE(output.contains("deviceIds"));
    ASSERT_TRUE(output.at("deviceIds").is_array());
    ASSERT_EQ(output.at("deviceIds").size(), PlatformIdentifiers::MAX_DEVICE_IDS);
    EXPECT_EQ(output.at("platformInstanceId"), PIID_16_UPPER);
    EXPECT_EQ(output.at("deviceIds").at(0), "00000000000000000000000000000000");
    EXPECT_EQ(output.at("deviceIds").at(PlatformIdentifiers::MAX_DEVICE_IDS - 1), "000000000000000000000000000003FF");

    constexpr std::string_view upper_hex = "0123456789ABCDEF";
    for (std::size_t index = 0; index < PlatformIdentifiers::MAX_DEVICE_IDS; ++index) {
        ASSERT_TRUE(output.at("deviceIds").at(index).is_string());
        EXPECT_EQ(output.at("deviceIds").at(index).get<std::string>(), generated_device_id(index, upper_hex));
    }
}

}  // namespace intel::dcap::poe::gen
