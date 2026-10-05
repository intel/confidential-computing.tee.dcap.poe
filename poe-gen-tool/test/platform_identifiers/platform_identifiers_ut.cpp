/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_identifiers/parser.h"
#include "utils.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <cstddef>
#include <initializer_list>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

constexpr std::string_view PIID_16_UPPER = "AABBCCDDEEFF00112233445566778899";
constexpr std::string_view PIID_16_MIXED = "aAbBcCdDeEfF00112233445566778899";
constexpr std::string_view PIID_32_UPPER = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
constexpr std::string_view PIID_32_LOWER = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

using OrderedJson = nlohmann::ordered_json;

PlatformIdentifiers parse_identifiers_text(std::string_view text) {
    return parse_identifiers(intel::dcap::poe::shared::string_as_bytes(text));
}

PlatformIdentifiers parse_identifiers_json(const OrderedJson& input) {
    const auto text = input.dump();
    return parse_identifiers_text(text);
}

void expect_parse_error(std::string_view text) {
    EXPECT_THROW((void)parse_identifiers_text(text), IdentifiersParseError);
}

void expect_parse_error_json(const OrderedJson& input) {
    EXPECT_THROW((void)parse_identifiers_json(input), IdentifiersParseError);
}

OrderedJson document(OrderedJson piid                      = OrderedJson{PIID_16_UPPER},
                     std::optional<OrderedJson> device_ids = std::nullopt) {
    OrderedJson result           = OrderedJson::object();
    result["syntaxVersion"]      = 1;
    result["platformInstanceId"] = std::move(piid);
    if (device_ids.has_value()) result["deviceIds"] = std::move(*device_ids);
    return result;
}

OrderedJson one_device_id(const OrderedJson& device_id) {
    return OrderedJson::array({device_id});
}

OrderedJson device_id_array(std::size_t count) {
    constexpr char hex[] = "0123456789ABCDEF";

    OrderedJson result = OrderedJson::array();
    for (std::size_t index = 0; index < count; ++index) {
        auto value = index;
        std::string id(32, '0');
        for (std::size_t digit = id.size(); digit != 0; --digit) {
            id[digit - 1] = hex[value & 0x0fU];
            value >>= 4U;
        }
        result.push_back(std::move(id));
    }
    return result;
}

std::string document_with_raw_utf8(std::initializer_list<unsigned int> bytes) {
    std::string result{R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":")"};
    for (const auto byte : bytes) {
        result.push_back(static_cast<char>(static_cast<unsigned char>(byte)));
    }
    result += R"("})";
    return result;
}

OrderedJson owned_extension() {
    OrderedJson nested_label = OrderedJson::object();
    nested_label["label"]    = "owned";

    OrderedJson extension = OrderedJson::object();
    extension["nested"]   = OrderedJson::array({true, 7, nested_label});
    return extension;
}

PlatformIdentifiers parse_owned_fixture() {
    OrderedJson input           = OrderedJson::object();
    input["syntaxVersion"]      = 1;
    input["platformInstanceId"] = PIID_16_UPPER;
    input["deviceIds"] = OrderedJson::array({"00112233445566778899AABBCCDDEEFF", "13579BDF2468ACE00123456789ABCDEF"});
    input["extension"] = owned_extension();
    return parse_identifiers_json(input);
}

void expect_owned_values(const PlatformIdentifiers& identifiers) {
    EXPECT_EQ(identifiers.piid().text(), PIID_16_UPPER);

    const auto device_ids = identifiers.device_ids();
    ASSERT_TRUE(device_ids.has_value());
    ASSERT_EQ(device_ids->size(), 2U);
    EXPECT_EQ((*device_ids)[0].text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ((*device_ids)[1].text(), "13579BDF2468ACE00123456789ABCDEF");

    const auto& extras = identifiers.extra_fields();
    ASSERT_EQ(extras.size(), 1U);
    EXPECT_EQ(extras.at("extension"), owned_extension());
}

}  // namespace

TEST(PlatformIdentifiersTest, FactoryCreatesCanonicalPiidOnlyValue) {
    const auto identifiers =
        make_platform_identifiers(PlatformInstanceId::parse(PIID_16_MIXED), std::nullopt, OrderedJson::object());

    EXPECT_EQ(identifiers.piid().text(), PIID_16_UPPER);
    EXPECT_FALSE(identifiers.device_ids().has_value());
    EXPECT_TRUE(identifiers.extra_fields().is_object());
    EXPECT_TRUE(identifiers.extra_fields().empty());
}

TEST(PlatformIdentifiersTest, FactoryRejectsInvalidDeviceIdCounts) {
    const auto piid      = PlatformInstanceId::parse(PIID_16_UPPER);
    const auto device_id = DeviceId::parse("00112233445566778899AABBCCDDEEFF");

    EXPECT_THROW((void)make_platform_identifiers(piid, std::vector<DeviceId>{}, OrderedJson::object()),
                 std::invalid_argument);
    EXPECT_THROW(
        (void)make_platform_identifiers(piid, std::vector<DeviceId>(PlatformIdentifiers::MAX_DEVICE_IDS + 1, device_id),
                                        OrderedJson::object()),
        std::invalid_argument);
}

TEST(PlatformIdentifiersTest, FactoryRejectsCanonicalDeviceIdDuplicates) {
    const auto piid             = PlatformInstanceId::parse(PIID_16_UPPER);
    const auto first_device_id  = DeviceId::parse("00112233445566778899aabbccddeeff");
    const auto second_device_id = DeviceId::parse("00112233445566778899AABBCCDDEEFF");

    ASSERT_EQ(first_device_id.text(), "00112233445566778899AABBCCDDEEFF");
    ASSERT_EQ(second_device_id.text(), "00112233445566778899AABBCCDDEEFF");

    EXPECT_THROW((void)make_platform_identifiers(piid, std::vector<DeviceId>{first_device_id, second_device_id},
                                                 OrderedJson::object()),
                 std::invalid_argument);
}

TEST(PlatformIdentifiersTest, FactoryRejectsInvalidExtraFields) {
    const auto piid = PlatformInstanceId::parse(PIID_16_UPPER);

    EXPECT_THROW((void)make_platform_identifiers(piid, std::nullopt, OrderedJson::array({1})), std::invalid_argument);

    OrderedJson syntax_version      = OrderedJson::object();
    syntax_version["syntaxVersion"] = 1;
    EXPECT_THROW((void)make_platform_identifiers(piid, std::nullopt, std::move(syntax_version)), std::invalid_argument);

    OrderedJson platform_instance_id           = OrderedJson::object();
    platform_instance_id["platformInstanceId"] = "AABBCCDDEEFF00112233445566778899";
    EXPECT_THROW((void)make_platform_identifiers(piid, std::nullopt, std::move(platform_instance_id)),
                 std::invalid_argument);

    OrderedJson device_ids  = OrderedJson::object();
    device_ids["deviceIds"] = OrderedJson::array();
    EXPECT_THROW((void)make_platform_identifiers(piid, std::nullopt, std::move(device_ids)), std::invalid_argument);
}

TEST(PlatformIdentifiersTest, PiidOnlyNormalizesMixedCaseAndHasNoDevicesOrExtras) {
    const auto input       = std::string{"\n  "} + document(PIID_16_MIXED).dump() + "\t ";
    const auto identifiers = parse_identifiers_text(input);

    EXPECT_EQ(identifiers.piid().text(), PIID_16_UPPER);
    EXPECT_FALSE(identifiers.device_ids().has_value());
    EXPECT_TRUE(identifiers.extra_fields().is_object());
    EXPECT_TRUE(identifiers.extra_fields().empty());
}

TEST(PlatformIdentifiersTest, AcceptsAndNormalizes32BytePiid) {
    const auto identifiers = parse_identifiers_json(document(PIID_32_LOWER));

    EXPECT_EQ(identifiers.piid().text(), PIID_32_UPPER);
}

TEST(PlatformIdentifiersTest, NormalizesDeviceIdsAndPreservesSourceOrder) {
    const auto identifiers = parse_identifiers_json(document(
        PIID_16_UPPER, OrderedJson::array({"00112233445566778899aabbccddeeff", "FFEEDDCCBBAA99887766554433221100",
                                          "13579bdf2468ace00123456789aBcDeF"})));

    const auto device_ids = identifiers.device_ids();
    ASSERT_TRUE(device_ids.has_value());
    ASSERT_EQ(device_ids->size(), 3U);
    EXPECT_EQ((*device_ids)[0].text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ((*device_ids)[1].text(), "FFEEDDCCBBAA99887766554433221100");
    EXPECT_EQ((*device_ids)[2].text(), "13579BDF2468ACE00123456789ABCDEF");
}

TEST(PlatformIdentifiersTest, AcceptsOneDeviceId) {
    const auto identifiers = parse_identifiers_json(document(PIID_16_UPPER, device_id_array(1)));

    const auto device_ids = identifiers.device_ids();
    ASSERT_TRUE(device_ids.has_value());
    ASSERT_EQ(device_ids->size(), 1U);
    EXPECT_EQ((*device_ids)[0].text(), "00000000000000000000000000000000");
}

TEST(PlatformIdentifiersTest, AcceptsMaximumDeviceIdCountWithUniqueGeneratedValues) {
    const auto identifiers =
        parse_identifiers_json(document(PIID_16_UPPER, device_id_array(PlatformIdentifiers::MAX_DEVICE_IDS)));

    const auto device_ids = identifiers.device_ids();
    ASSERT_TRUE(device_ids.has_value());
    ASSERT_EQ(device_ids->size(), PlatformIdentifiers::MAX_DEVICE_IDS);
    EXPECT_EQ((*device_ids)[0].text(), "00000000000000000000000000000000");
    EXPECT_EQ((*device_ids)[PlatformIdentifiers::MAX_DEVICE_IDS - 1].text(), "000000000000000000000000000003FF");
}

TEST(PlatformIdentifiersTest, RejectsEmptyAndOutOfRangeDeviceIdArrays) {
    expect_parse_error_json(document(PIID_16_UPPER, OrderedJson::array()));
    expect_parse_error_json(document(PIID_16_UPPER, device_id_array(PlatformIdentifiers::MAX_DEVICE_IDS + 1)));
}

TEST(PlatformIdentifiersTest, RejectsNonArrayDeviceIdsValues) {
    expect_parse_error_json(document(PIID_16_UPPER, OrderedJson::object()));
}

TEST(PlatformIdentifiersTest, RejectsNonStringDeviceIdEntries) {
    expect_parse_error_json(
        document(PIID_16_UPPER, OrderedJson::array({"00112233445566778899AABBCCDDEEFF", OrderedJson::object()})));
}

TEST(PlatformIdentifiersTest, RejectsMalformedDeviceIdGrammar) {
    expect_parse_error_json(document(PIID_16_UPPER, one_device_id("00112233445566778899aabbccddeefg")));
    expect_parse_error_json(document(PIID_16_UPPER, one_device_id("001122334455667-8899aabbccddeeff")));
    expect_parse_error_json(document(PIID_16_UPPER, one_device_id("001122334455667 8899aabbccddeeff")));
}

TEST(PlatformIdentifiersTest, RejectsExactAndCaseNormalizedDeviceIdDuplicates) {
    expect_parse_error_json(document(PIID_16_UPPER, OrderedJson::array({
                                                       "00112233445566778899aabbccddeeff",
                                                       "00112233445566778899aabbccddeeff",
                                                   })));
    expect_parse_error_json(document(PIID_16_UPPER, OrderedJson::array({
                                                       "00112233445566778899aabbccddeeff",
                                                       "00112233445566778899AABBCCDDEEFF",
                                                   })));
    expect_parse_error_json(document(PIID_16_UPPER, OrderedJson::array({
                                                       "00112233445566778899aabbccddeeff",
                                                       "FFEEDDCCBBAA99887766554433221100",
                                                       "00112233445566778899AABBCCDDEEFF",
                                                   })));
}

TEST(PlatformIdentifiersTest, RejectsMissingAndNonObjectRootDocuments) {
    expect_parse_error_json(OrderedJson::array());

    OrderedJson missing_platform_instance_id      = OrderedJson::object();
    missing_platform_instance_id["syntaxVersion"] = 1;
    expect_parse_error_json(missing_platform_instance_id);
}

TEST(PlatformIdentifiersTest, RejectsNonStringPlatformInstanceIds) {
    expect_parse_error_json(document(42));
}

TEST(PlatformIdentifiersTest, RejectsMalformedPlatformInstanceIdWidthsAndGrammar) {
    expect_parse_error_json(document(std::string(34, 'a')));
    expect_parse_error_json(document(std::string(33, 'a')));
    expect_parse_error_json(document("0xaabbccddeeff00112233445566778899"));
    expect_parse_error_json(document("aabbccdd-eeff00112233445566778899"));
    expect_parse_error_json(document(" aabbccddeeff00112233445566778899"));
    expect_parse_error_json(document("aabbccddeeff0011223344556677889g"));
}

TEST(PlatformIdentifiersTest, RequiresIntegerSyntaxVersionOne) {
    OrderedJson missing_syntax_version           = OrderedJson::object();
    missing_syntax_version["platformInstanceId"] = PIID_16_UPPER;
    expect_parse_error_json(missing_syntax_version);

    auto input             = document();
    input["syntaxVersion"] = "1";
    expect_parse_error_json(input);

    input["syntaxVersion"] = 2;
    expect_parse_error_json(input);
}

TEST(PlatformIdentifiersTest, CapturesUnknownMembersAsOrderedOpaqueJson) {
    OrderedJson nested_label = OrderedJson::object();
    nested_label["label"]    = "value";

    OrderedJson unknown_before = OrderedJson::object();
    unknown_before["nested"]   = OrderedJson::array({1, true, nullptr, nested_label});

    OrderedJson unknown_after = OrderedJson::object();
    unknown_after["answer"]   = false;

    OrderedJson verification_result = OrderedJson::array({"caller", 7});

    OrderedJson pcm_verified   = OrderedJson::object();
    pcm_verified["unexpected"] = true;

    OrderedJson input                       = OrderedJson::object();
    input["unknownBefore"]                  = unknown_before;
    input["syntaxVersion"]                  = 1;
    input["deviceIdProvenanceVerification"] = nullptr;
    input["platformInstanceId"]             = PIID_16_UPPER;
    input["trusted"]                        = false;
    input["deviceIds"] = OrderedJson::array({"00112233445566778899AABBCCDDEEFF", "13579BDF2468ACE00123456789ABCDEF"});
    input["verificationResult"] = verification_result;
    input["pcmVerified"]        = pcm_verified;
    input["nothing"]            = nullptr;
    input["fraction"]           = 1.5;
    input["escaped"]            = "line\nfeed";
    input["unknownAfter"]       = unknown_after;

    const auto identifiers = parse_identifiers_json(input);

    EXPECT_EQ(identifiers.piid().text(), PIID_16_UPPER);

    const auto& extras = identifiers.extra_fields();
    ASSERT_TRUE(extras.is_object());
    ASSERT_EQ(extras.size(), 9U);
    const std::vector<std::string_view> expected_keys = {
        "unknownBefore", "deviceIdProvenanceVerification",
        "trusted",       "verificationResult",
        "pcmVerified",   "nothing",
        "fraction",      "escaped",
        "unknownAfter",
    };
    std::size_t key_index = 0;
    for (const auto& item : extras.items()) {
        ASSERT_LT(key_index, expected_keys.size());
        EXPECT_EQ(item.key(), expected_keys[key_index]);
        ++key_index;
    }
    ASSERT_EQ(key_index, expected_keys.size());

    EXPECT_EQ(extras.at("unknownBefore"), unknown_before);
    EXPECT_TRUE(extras.at("deviceIdProvenanceVerification").is_null());
    EXPECT_EQ(extras.at("trusted"), false);
    EXPECT_EQ(extras.at("verificationResult"), verification_result);
    EXPECT_EQ(extras.at("pcmVerified"), pcm_verified);
    EXPECT_TRUE(extras.at("nothing").is_null());
    EXPECT_EQ(extras.at("fraction"), 1.5);
    EXPECT_EQ(extras.at("escaped"), "line\nfeed");
    EXPECT_EQ(extras.at("unknownAfter"), unknown_after);

    EXPECT_FALSE(extras.contains("syntaxVersion"));
    EXPECT_FALSE(extras.contains("platformInstanceId"));
    EXPECT_FALSE(extras.contains("deviceIds"));
}

TEST(PlatformIdentifiersTest, ParsedResultOwnsValuesAfterInputStorageDiesAndRepeatedAccessIsStable) {
    const auto identifiers = parse_owned_fixture();

    const auto& first_piid  = identifiers.piid();
    const auto& second_piid = identifiers.piid();
    EXPECT_EQ(first_piid.text(), PIID_16_UPPER);
    EXPECT_EQ(second_piid.text(), first_piid.text());

    const auto first_device_ids  = identifiers.device_ids();
    const auto second_device_ids = identifiers.device_ids();
    ASSERT_TRUE(first_device_ids.has_value());
    ASSERT_TRUE(second_device_ids.has_value());
    ASSERT_EQ(first_device_ids->size(), 2U);
    ASSERT_EQ(second_device_ids->size(), first_device_ids->size());
    EXPECT_EQ((*first_device_ids)[0].text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ((*first_device_ids)[1].text(), "13579BDF2468ACE00123456789ABCDEF");
    EXPECT_EQ((*first_device_ids)[0].text(), (*second_device_ids)[0].text());
    EXPECT_EQ((*first_device_ids)[1].text(), (*second_device_ids)[1].text());

    const auto& first_extras  = identifiers.extra_fields();
    const auto& second_extras = identifiers.extra_fields();
    EXPECT_EQ(first_extras.dump(), second_extras.dump());
    EXPECT_EQ(first_extras.at("extension"), owned_extension());
}

TEST(PlatformIdentifiersTest, CopyConstructionAndAssignmentRetainParsedValues) {
    const auto source           = parse_owned_fixture();
    const auto copy_constructed = source;
    expect_owned_values(copy_constructed);

    auto copy_assigned = parse_identifiers_json(document(PIID_32_UPPER));
    copy_assigned      = source;
    expect_owned_values(copy_assigned);
}

TEST(PlatformIdentifiersTest, MoveConstructionAndAssignmentRetainParsedValues) {
    auto move_construct_source = parse_owned_fixture();
    auto move_constructed      = std::move(move_construct_source);
    expect_owned_values(move_constructed);

    auto move_assign_source = parse_owned_fixture();
    auto move_assigned      = parse_identifiers_json(document(PIID_32_UPPER));
    move_assigned           = std::move(move_assign_source);
    expect_owned_values(move_assigned);
}

TEST(PlatformIdentifiersTest, RejectsMalformedJson) {
    expect_parse_error("");
    expect_parse_error(" \n\t");
    expect_parse_error(R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899")");
    expect_parse_error(R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899",})");
    expect_parse_error(R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\x"})");
}

TEST(PlatformIdentifiersTest, RejectsMalformedSurrogateEscapes) {
    expect_parse_error(
        R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\uD800"})");
    expect_parse_error(
        R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\uDC00"})");
    expect_parse_error(
        R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\uD800\u0041"})");
    expect_parse_error(
        R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\uD800\uD800"})");
    expect_parse_error(
        R"({"syntaxVersion":1,"platformInstanceId":"AABBCCDDEEFF00112233445566778899","opaque":"\uDC00\uDC00"})");
}

TEST(PlatformIdentifiersTest, RejectsMalformedUtf8Bytes) {
    expect_parse_error(document_with_raw_utf8({0x80U}));
    expect_parse_error(document_with_raw_utf8({0xC0U, 0xAFU}));
    expect_parse_error(document_with_raw_utf8({0xE2U, 0x82U}));
}

}  // namespace intel::dcap::poe::gen
