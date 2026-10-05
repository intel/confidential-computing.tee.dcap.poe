/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/pcm_parser.h"

#include "utils.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <iomanip>
#include <optional>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

constexpr std::string_view PIID_32          = "000102030405060708090A0B0C0D0E0F"
                                             "101112131415161718191A1B1C1D1E1F";
constexpr std::string_view EXPECTED_PIID_16 = "AABBCCDDEEFF00112233445566778899";
constexpr std::string_view EXPECTED_PIID_32 = "000102030405060708090A0B0C0D0E0F"
                                             "101112131415161718191A1B1C1D1E1F";

const nlohmann::ordered_json PIID_16            = "aAbBcCdDeEfF00112233445566778899";
const nlohmann::ordered_json ISSUE_DATE         = "2026-02-28T12:34:56Z";
const nlohmann::ordered_json NEXT_UPDATE        = "2026-03-01T00:00:00Z";
const nlohmann::ordered_json DEVICE_IDS         =
    nlohmann::ordered_json::array({"aAbBcCdDeEfF00112233445566778899", "00112233445566778899AABBCCDDEEFF"});
const nlohmann::ordered_json SIGNATURE          = "deadbeef";
const nlohmann::ordered_json ISSUER_CHAIN       = nlohmann::ordered_json::array({"leaf-placeholder", "root-placeholder"});
const nlohmann::ordered_json ORDERED_DEVICE_IDS = nlohmann::ordered_json::array(
    {"bb00112233445566778899AABBCCDDEE", "aa00112233445566778899AABBCCDDEE", "cc00112233445566778899AABBCCDDEE"});

std::vector<std::byte> owned_bytes(std::string_view value) {
    const auto bytes = shared::string_as_bytes(value);
    return std::vector<std::byte>(bytes.begin(), bytes.end());
}

std::vector<std::byte> json_to_bytes(const nlohmann::ordered_json& document) {
    const auto serialized = document.dump();
    return owned_bytes(serialized);
}

nlohmann::ordered_json make_body(nlohmann::ordered_json id = "PCM", nlohmann::ordered_json version = 1,
                                 nlohmann::ordered_json issue_date        = ISSUE_DATE,
                                 nlohmann::ordered_json next_update       = NEXT_UPDATE,
                                 nlohmann::ordered_json platform_instance = PIID_16,
                                 nlohmann::ordered_json device_ids        = DEVICE_IDS) {
    return {
        {"id", std::move(id)},
        {"version", std::move(version)},
        {"issueDate", std::move(issue_date)},
        {"nextUpdate", std::move(next_update)},
        {"platformInstanceID", std::move(platform_instance)},
        {"deviceIDs", std::move(device_ids)},
    };
}

nlohmann::ordered_json make_envelope(nlohmann::ordered_json body, nlohmann::ordered_json signature = SIGNATURE,
                                     nlohmann::ordered_json chain = ISSUER_CHAIN) {
    return {
        {"platformComposition", std::move(body)},
        {"signature", std::move(signature)},
        {"issuerCertificateChain", std::move(chain)},
    };
}

nlohmann::ordered_json make_device_ids(std::size_t count) {
    constexpr std::string_view suffix = "00112233445566778899AABBCCDD";

    nlohmann::ordered_json result = nlohmann::ordered_json::array();
    for (std::size_t index = 0; index < count; ++index) {
        std::ostringstream id;
        id << std::uppercase << std::hex << std::setw(4) << std::setfill('0') << index << suffix;
        result.push_back(id.str());
    }
    return result;
}

std::chrono::sys_seconds utc_seconds(int year, unsigned month, unsigned day, int hour, int minute, int second) {
    const auto date =
        std::chrono::sys_days{std::chrono::year{year} / std::chrono::month{month} / std::chrono::day{day}};
    return std::chrono::sys_seconds{date.time_since_epoch() + std::chrono::hours{hour} + std::chrono::minutes{minute} +
                                    std::chrono::seconds{second}};
}

void expect_rejected(std::string_view document) {
    const auto input = owned_bytes(document);
    EXPECT_THROW((void)parse_pcm(std::span<const std::byte>{input}), PcmParseError);
}

void expect_rejected(const nlohmann::ordered_json& document) {
    const auto input = json_to_bytes(document);
    EXPECT_THROW((void)parse_pcm(std::span<const std::byte>{input}), PcmParseError);
}

TEST(PcmParserTest, ValidEnvelopeReturnsAllPublicFields) {
    const auto input = json_to_bytes(make_envelope(make_body()));

    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    const auto& result = *parsed;
    EXPECT_EQ(result.piid.text(), EXPECTED_PIID_16);
    ASSERT_EQ(result.device_ids.size(), 2U);
    EXPECT_EQ(result.device_ids[0].text(), "AABBCCDDEEFF00112233445566778899");
    EXPECT_EQ(result.device_ids[1].text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ(result.issue_date, utc_seconds(2026, 2, 28, 12, 34, 56));
    EXPECT_EQ(result.next_update, utc_seconds(2026, 3, 1, 0, 0, 0));
    EXPECT_EQ(result.signature_hex, "deadbeef");
    EXPECT_EQ(result.issuer_certificate_chain, (std::vector<std::string>{"leaf-placeholder", "root-placeholder"}));

    const auto expected_signed_bytes = owned_bytes(std::string_view{
        R"({"id":"PCM","version":1,"issueDate":"2026-02-28T12:34:56Z","nextUpdate":"2026-03-01T00:00:00Z","platformInstanceID":"aAbBcCdDeEfF00112233445566778899","deviceIDs":["aAbBcCdDeEfF00112233445566778899","00112233445566778899AABBCCDDEEFF"]})"});
    EXPECT_EQ(result.signed_bytes, expected_signed_bytes);
}

TEST(PcmParserTest, Accepts32BytePlatformInstanceId) {
    const auto input = json_to_bytes(make_envelope(make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, std::string{PIID_32})));
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    EXPECT_EQ(parsed->piid.text(), EXPECTED_PIID_32);
}

TEST(PcmParserTest, Accepts16ByteDeviceIdsAndPreservesArrayOrder) {
    const auto device_ids = nlohmann::ordered_json::array(
        {"ab00112233445566778899aabbccddee", "00112233445566778899aabbccddeeff", "11223344556677889900aabbccddeeff"});
    const auto input = json_to_bytes(make_envelope(make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, device_ids)));
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    ASSERT_EQ(parsed->device_ids.size(), 3U);
    EXPECT_EQ(parsed->device_ids[0].text(), "AB00112233445566778899AABBCCDDEE");
    EXPECT_EQ(parsed->device_ids[1].text(), "00112233445566778899AABBCCDDEEFF");
    EXPECT_EQ(parsed->device_ids[2].text(), "11223344556677889900AABBCCDDEEFF");
}

TEST(PcmParserTest, AcceptsOneDeviceId) {
    const auto input =
        json_to_bytes(make_envelope(make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16,
                                              nlohmann::ordered_json::array({"de00112233445566778899aabbccddee"}))));
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    ASSERT_EQ(parsed->device_ids.size(), 1U);
    EXPECT_EQ(parsed->device_ids[0].text(), "DE00112233445566778899AABBCCDDEE");
}

TEST(PcmParserTest, Accepts1024DeviceIds) {
    const auto devices = make_device_ids(1024);
    const auto input   = json_to_bytes(make_envelope(make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, devices)));
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    ASSERT_EQ(parsed->device_ids.size(), 1024U);
    EXPECT_EQ(parsed->device_ids.front().text(), "000000112233445566778899AABBCCDD");
    EXPECT_EQ(parsed->device_ids.back().text(), "03FF00112233445566778899AABBCCDD");
}

TEST(PcmParserTest, RejectsDeviceIdCardinalityOutsideOneThrough1024) {
    for (const std::size_t count : {std::size_t{0}, std::size_t{1025}}) {
        const auto devices = make_device_ids(count);
        expect_rejected(make_envelope(make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, devices)));
    }
}

TEST(PcmParserTest, RejectsMalformedPlatformInstanceIdForms) {
    const std::vector<std::string> invalid_values{
        "",
        std::string(31, 'a'),
        std::string(30, 'a'),
        std::string(34, 'a'),
        "0xaabbccddeeff00112233445566778899",
        "aabbccddeeff0011-2233445566778899",
        " aabbccddeeff00112233445566778899",
        "aabbccddeeff00112233445566778899 ",
        "aabbccddeeff0011223344556677889g",
    };

    for (const auto& value : invalid_values) {
        const auto body = make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, value, DEVICE_IDS);
        expect_rejected(make_envelope(body));
    }
}

TEST(PcmParserTest, RejectsMalformedDeviceIdForms) {
    const std::vector<std::string> invalid_values{
        "", "a", "0xaabb", "aa-bb", " aabb", "aabb ", "aabbccddeeff0011223344556677889g", "aa bb",
    };

    for (const auto& value : invalid_values) {
        const auto device_ids = nlohmann::ordered_json::array({value});
        const auto body       = make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, device_ids);
        expect_rejected(make_envelope(body));
    }
}

TEST(PcmParserTest, RejectsCanonicalDeviceIdDuplicates) {
    const auto body = make_body(
        "PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16,
        nlohmann::ordered_json::array({"aabbccddeeff00112233445566778899", "AABBCCDDEEFF00112233445566778899"}));
    expect_rejected(make_envelope(body));
}

TEST(PcmParserTest, RejectsMalformedOrNonObjectInput) {
    for (const auto document : {std::string_view{""}, std::string_view{"{"}, std::string_view{"[]"},
                                std::string_view{"null"}, std::string_view{R"("text")"}}) {
        expect_rejected(document);
    }
}

TEST(PcmParserTest, RequiresEnvelopeMembers) {
    const auto body = make_body();
    expect_rejected(nlohmann::ordered_json{{"signature", SIGNATURE}, {"issuerCertificateChain", ISSUER_CHAIN}});
    expect_rejected(nlohmann::ordered_json{{"platformComposition", body}, {"issuerCertificateChain", ISSUER_CHAIN}});
    expect_rejected(nlohmann::ordered_json{{"platformComposition", body}, {"signature", SIGNATURE}});
}

TEST(PcmParserTest, RequiresEnvelopeMemberTypes) {
    const auto body = make_body();
    const std::vector<nlohmann::ordered_json> invalid_documents{
        make_envelope(nlohmann::ordered_json::array()),
        make_envelope(body, 17),
        make_envelope(body, nlohmann::ordered_json::array()),
        make_envelope(body, SIGNATURE, nlohmann::ordered_json::object()),
        make_envelope(body, SIGNATURE, "leaf"),
    };

    for (const auto& document : invalid_documents)
        expect_rejected(document);
}

TEST(PcmParserTest, RequiresBodyMembers) {
    for (const auto member :
         {std::string_view{"id"}, std::string_view{"version"}, std::string_view{"issueDate"},
          std::string_view{"nextUpdate"}, std::string_view{"platformInstanceID"}, std::string_view{"deviceIDs"}}) {
        auto body = make_body();
        body.erase(std::string{member});
        expect_rejected(make_envelope(body));
    }
}

TEST(PcmParserTest, RequiresBodyTypesAndConstants) {
    const std::vector<nlohmann::ordered_json> invalid_bodies{
        make_body("NOT_PCM"),
        make_body(1),
        make_body("PCM", 2),
        make_body("PCM", "1"),
        make_body("PCM", 1.5),
        make_body("PCM", 1, 17),
        make_body("PCM", 1, ISSUE_DATE, 17),
        make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, 17),
        make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, "00112233445566778899AABBCCDDEEFF"),
        make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, nlohmann::ordered_json::array({17})),
    };

    for (const auto& body : invalid_bodies)
        expect_rejected(make_envelope(body));
}

TEST(PcmParserTest, AcceptsUnknownEnvelopeAndBodyMembersAndRetainsUnknownBodyValues) {
    auto body          = make_body();
    body["unexpected"] = "retained";

    auto envelope                  = make_envelope(std::move(body));
    envelope["unexpectedEnvelope"] = true;
    const auto input               = json_to_bytes(envelope);

    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    const auto expected_signed_bytes = owned_bytes(std::string_view{
        R"({"id":"PCM","version":1,"issueDate":"2026-02-28T12:34:56Z","nextUpdate":"2026-03-01T00:00:00Z","platformInstanceID":"aAbBcCdDeEfF00112233445566778899","deviceIDs":["aAbBcCdDeEfF00112233445566778899","00112233445566778899AABBCCDDEEFF"],"unexpected":"retained"})"});
    EXPECT_EQ(parsed->signed_bytes, expected_signed_bytes);
}

TEST(PcmParserTest, AcceptsHexSignatureWithoutImposingCryptographicLength) {
    const auto document = make_envelope(make_body(), "a1");
    const auto input    = json_to_bytes(document);
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->signature_hex, "a1");
}

TEST(PcmParserTest, AcceptsMixedCaseHexSignature) {
    const auto document = make_envelope(make_body(), "DeAdBeEf");
    const auto input    = json_to_bytes(document);
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->signature_hex, "DeAdBeEf");
}

TEST(PcmParserTest, RejectsNonHexadecimalOrNonStringSignatures) {
    const std::vector<nlohmann::ordered_json> invalid_signatures{
        17, true, nlohmann::ordered_json::array(), nlohmann::ordered_json::object(), "not-hex", "a1xz",
    };

    for (const auto& signature : invalid_signatures)
        expect_rejected(make_envelope(make_body(), signature, ISSUER_CHAIN));
}

TEST(PcmParserTest, PreservesIssuerChainStringsWithoutDecoding) {
    const auto chain = nlohmann::ordered_json::array({"not-a-certificate", "also-not-der"});
    const auto input = json_to_bytes(make_envelope(make_body(), SIGNATURE, chain));
    std::optional<ParsedPcm> parsed;
    ASSERT_NO_THROW(parsed.emplace(parse_pcm(std::span<const std::byte>{input})));
    ASSERT_TRUE(parsed.has_value());

    EXPECT_EQ(parsed->issuer_certificate_chain, (std::vector<std::string>{"not-a-certificate", "also-not-der"}));
}

TEST(PcmParserTest, RejectsNonStringIssuerChainEntries) {
    const std::vector<nlohmann::ordered_json> invalid_chains{
        nlohmann::ordered_json::array({17}),
        nlohmann::ordered_json::array({nullptr}),
        nlohmann::ordered_json::array({nlohmann::ordered_json::object()}),
        nlohmann::ordered_json::array({"leaf", 17}),
    };

    for (const auto& chain : invalid_chains)
        expect_rejected(make_envelope(make_body(), SIGNATURE, chain));
}

TEST(PcmParserTest, RequiresExactUtcTimestampGrammar) {
    const std::vector<std::string> invalid_dates{
        "2026-02-28t12:34:56Z",      "2026-02-28T12:34:56z",      "2026-02-28T12:34:56.000Z",
        "2026-02-28T12:34:56+00:00", "2026-02-28T12:34:56-00:00", "2026-02-28T12:34:56+02:00",
        "2026-02-28T12:34:56",       "2026-02-28 12:34:56Z",      "2026-02-28T12:34Z",
        "2026-02-28T1:34:56Z",
    };

    for (const auto& value : invalid_dates) {
        expect_rejected(make_envelope(make_body("PCM", 1, value, NEXT_UPDATE)));
        expect_rejected(make_envelope(make_body("PCM", 1, ISSUE_DATE, value)));
    }
}

TEST(PcmParserTest, RejectsInvalidCalendarAndTimeValues) {
    const std::vector<std::string> invalid_dates{
        "2026-00-01T00:00:00Z", "2026-13-01T00:00:00Z", "2026-02-00T00:00:00Z", "2026-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z", "2026-01-01T00:00:60Z",
    };

    for (const auto& value : invalid_dates) {
        expect_rejected(make_envelope(make_body("PCM", 1, value, NEXT_UPDATE)));
        expect_rejected(make_envelope(make_body("PCM", 1, ISSUE_DATE, value)));
    }
}

TEST(PcmParserTest, WhitespaceDoesNotAffectCompactSignedBody) {
    const auto compact_body     = make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, ORDERED_DEVICE_IDS);
    const auto compact_input    = json_to_bytes(make_envelope(compact_body));
    const auto whitespace_input = owned_bytes(std::string_view{R"JSON(
{
  "issuerCertificateChain": [ "leaf-placeholder", "root-placeholder" ],
  "signature": "deadbeef",
  "platformComposition": {
    "id" : "PCM",
    "version" : 1,
    "issueDate" : "2026-02-28T12:34:56Z",
    "nextUpdate" : "2026-03-01T00:00:00Z",
    "platformInstanceID" : "aAbBcCdDeEfF00112233445566778899",
    "deviceIDs" : [ "bb00112233445566778899AABBCCDDEE", "aa00112233445566778899AABBCCDDEE", "cc00112233445566778899AABBCCDDEE" ]
  }
}
)JSON"});

    std::optional<ParsedPcm> compact;
    std::optional<ParsedPcm> whitespace;
    ASSERT_NO_THROW(compact.emplace(parse_pcm(std::span<const std::byte>{compact_input})));
    ASSERT_NO_THROW(whitespace.emplace(parse_pcm(std::span<const std::byte>{whitespace_input})));
    ASSERT_TRUE(compact.has_value());
    ASSERT_TRUE(whitespace.has_value());

    EXPECT_EQ(compact->signed_bytes, whitespace->signed_bytes);
    const auto expected_signed_bytes = owned_bytes(std::string_view{
        R"({"id":"PCM","version":1,"issueDate":"2026-02-28T12:34:56Z","nextUpdate":"2026-03-01T00:00:00Z","platformInstanceID":"aAbBcCdDeEfF00112233445566778899","deviceIDs":["bb00112233445566778899AABBCCDDEE","aa00112233445566778899AABBCCDDEE","cc00112233445566778899AABBCCDDEE"]})"});
    EXPECT_EQ(compact->signed_bytes, expected_signed_bytes);
}

TEST(PcmParserTest, ReorderedBodyMembersChangeSignedBytesAndAreNotJcsSorted) {
    const auto ordered_body   = make_body("PCM", 1, ISSUE_DATE, NEXT_UPDATE, PIID_16, ORDERED_DEVICE_IDS);
    const auto reordered_body = nlohmann::ordered_json{
        {"deviceIDs", ORDERED_DEVICE_IDS}, {"id", "PCM"},
        {"issueDate", ISSUE_DATE},        {"version", 1},
        {"platformInstanceID", PIID_16},  {"nextUpdate", NEXT_UPDATE},
    };

    const auto ordered_input   = json_to_bytes(make_envelope(ordered_body));
    const auto reordered_input = json_to_bytes(make_envelope(reordered_body));
    std::optional<ParsedPcm> ordered;
    std::optional<ParsedPcm> reordered;
    ASSERT_NO_THROW(ordered.emplace(parse_pcm(std::span<const std::byte>{ordered_input})));
    ASSERT_NO_THROW(reordered.emplace(parse_pcm(std::span<const std::byte>{reordered_input})));
    ASSERT_TRUE(ordered.has_value());
    ASSERT_TRUE(reordered.has_value());

    ASSERT_EQ(reordered->device_ids.size(), 3U);
    EXPECT_EQ(reordered->device_ids[0].text(), "BB00112233445566778899AABBCCDDEE");
    EXPECT_EQ(reordered->device_ids[1].text(), "AA00112233445566778899AABBCCDDEE");
    EXPECT_EQ(reordered->device_ids[2].text(), "CC00112233445566778899AABBCCDDEE");
    EXPECT_NE(ordered->signed_bytes, reordered->signed_bytes);

    const auto expected_reordered_bytes = owned_bytes(std::string_view{
        R"({"deviceIDs":["bb00112233445566778899AABBCCDDEE","aa00112233445566778899AABBCCDDEE","cc00112233445566778899AABBCCDDEE"],"id":"PCM","issueDate":"2026-02-28T12:34:56Z","version":1,"platformInstanceID":"aAbBcCdDeEfF00112233445566778899","nextUpdate":"2026-03-01T00:00:00Z"})"});
    EXPECT_EQ(reordered->signed_bytes, expected_reordered_bytes);

    const auto jcs_sorted_bytes = owned_bytes(std::string_view{
        R"({"deviceIDs":["bb00112233445566778899AABBCCDDEE","aa00112233445566778899AABBCCDDEE","cc00112233445566778899AABBCCDDEE"],"id":"PCM","issueDate":"2026-02-28T12:34:56Z","nextUpdate":"2026-03-01T00:00:00Z","platformInstanceID":"aAbBcCdDeEfF00112233445566778899","version":1})"});
    EXPECT_NE(ordered->signed_bytes, jcs_sorted_bytes);
    EXPECT_NE(reordered->signed_bytes, jcs_sorted_bytes);
}

}  // namespace
}  // namespace intel::dcap::poe::gen
