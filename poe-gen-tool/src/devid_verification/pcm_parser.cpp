/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/pcm_parser.h"

#include "rfc3339.h"
#include "utils.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

using OrderedJson = nlohmann::ordered_json;

[[nodiscard]] bool is_hex_digit(const char character) noexcept {
    const auto value = static_cast<unsigned char>(character);
    return (value >= static_cast<unsigned char>('0') && value <= static_cast<unsigned char>('9')) ||
           (value >= static_cast<unsigned char>('a') && value <= static_cast<unsigned char>('f')) ||
           (value >= static_cast<unsigned char>('A') && value <= static_cast<unsigned char>('F'));
}

[[nodiscard]] bool is_hex_string(std::string_view value) noexcept {
    if (value.size() % 2 != 0) return false;

    for (const char character : value) {
        if (!is_hex_digit(character)) return false;
    }

    return true;
}

[[nodiscard]] bool is_decimal_digit(const char character) noexcept {
    return character >= '0' && character <= '9';
}

[[nodiscard]] bool has_pcm_timestamp_shape(std::string_view value) noexcept {
    if (value.size() != 20 || value[4] != '-' || value[7] != '-' || value[10] != 'T' || value[13] != ':' ||
        value[16] != ':' || value[19] != 'Z') {
        return false;
    }

    for (std::size_t index = 0; index < value.size(); ++index) {
        if (index == 4 || index == 7 || index == 10 || index == 13 || index == 16 || index == 19) continue;
        if (!is_decimal_digit(value[index])) return false;
    }
    return true;
}

[[nodiscard]] const OrderedJson& required_member(const OrderedJson& object, std::string_view name) {
    const std::string key{name};
    if (!object.contains(key)) throw PcmParseError("missing required PCM member '" + key + "'");
    return object.at(key);
}

[[nodiscard]] const std::string& required_string(const OrderedJson& object, std::string_view name) {
    const auto& value = required_member(object, name);
    if (!value.is_string()) throw PcmParseError("PCM member '" + std::string{name} + "' must be a string");
    return value.get_ref<const std::string&>();
}

[[nodiscard]] std::chrono::sys_seconds parse_pcm_timestamp(const std::string& value) {
    if (!has_pcm_timestamp_shape(value)) {
        throw PcmParseError("PCM timestamps must use YYYY-MM-DDTHH:MM:SSZ");
    }

    return std::chrono::time_point_cast<std::chrono::seconds>(shared::parse_rfc3339(value));
}

}  // namespace

ParsedPcm parse_pcm(std::span<const std::byte> input) {
    OrderedJson document;
    try {
        document = OrderedJson::parse(shared::bytes_as_string(input));
    } catch (const OrderedJson::exception& error) {
        throw PcmParseError(error.what());
    }

    if (!document.is_object()) throw PcmParseError("PCM top-level JSON value must be an object");

    const auto& body = required_member(document, "platformComposition");
    if (!body.is_object()) throw PcmParseError("PCM member 'platformComposition' must be an object");

    const auto& signature = required_string(document, "signature");
    if (signature.empty() || !is_hex_string(signature)) {
        throw PcmParseError("PCM member 'signature' must be a non-empty, even-length hexadecimal string");
    }

    const auto& chain = required_member(document, "issuerCertificateChain");
    if (!chain.is_array()) throw PcmParseError("PCM member 'issuerCertificateChain' must be an array");

    const auto& id = required_string(body, "id");
    if (id != "PCM") throw PcmParseError("PCM body member 'id' must be 'PCM'");

    const auto& version = required_member(body, "version");
    if (!version.is_number_integer() || version != 1) {
        throw PcmParseError("PCM body member 'version' must be integer 1");
    }

    const auto& issue_date_text  = required_string(body, "issueDate");
    const auto& next_update_text = required_string(body, "nextUpdate");
    std::chrono::sys_seconds issue_date;
    std::chrono::sys_seconds next_update;
    try {
        issue_date  = parse_pcm_timestamp(issue_date_text);
        next_update = parse_pcm_timestamp(next_update_text);
    } catch (const std::invalid_argument& error) {
        throw PcmParseError(error.what());
    }

    const auto& piid_text = required_string(body, "platformInstanceID");
    const auto piid       = [&]() -> PlatformInstanceId {
        try {
            return PlatformInstanceId::parse(piid_text);
        } catch (const std::invalid_argument& error) {
            throw PcmParseError(error.what());
        }
    }();

    const auto& device_values = required_member(body, "deviceIDs");
    if (!device_values.is_array()) throw PcmParseError("PCM member 'deviceIDs' must be an array");
    if (device_values.empty() || device_values.size() > 1024) {
        throw PcmParseError("PCM body member 'deviceIDs' must contain between 1 and 1024 entries");
    }

    std::vector<DeviceId> device_ids;
    device_ids.reserve(device_values.size());
    std::unordered_set<std::string> seen_device_ids;
    seen_device_ids.reserve(device_values.size());
    for (const auto& device_value : device_values) {
        if (!device_value.is_string()) throw PcmParseError("PCM device IDs must be strings");

        const auto device_id = [&]() -> DeviceId {
            try {
                return DeviceId::parse(device_value.get_ref<const std::string&>());
            } catch (const std::invalid_argument& error) {
                throw PcmParseError(error.what());
            }
        }();
        if (!seen_device_ids.emplace(std::string{device_id.text()}).second) {
            throw PcmParseError("PCM device IDs must be unique");
        }
        device_ids.push_back(device_id);
    }

    std::vector<std::string> issuer_certificate_chain;
    issuer_certificate_chain.reserve(chain.size());
    for (const auto& entry : chain) {
        if (!entry.is_string()) throw PcmParseError("PCM issuer certificate chain entries must be strings");
        issuer_certificate_chain.emplace_back(entry.get_ref<const std::string&>());
    }

    std::string serialized_body;
    try {
        serialized_body = body.dump(-1, ' ', false);
    } catch (const OrderedJson::exception& error) {
        throw PcmParseError(error.what());
    }

    const auto serialized_body_bytes = shared::string_as_bytes(serialized_body);
    return ParsedPcm{piid,
                     std::move(device_ids),
                     issue_date,
                     next_update,
                     std::vector<std::byte>{serialized_body_bytes.begin(), serialized_body_bytes.end()},
                     std::string{signature},
                     std::move(issuer_certificate_chain)};
}

}  // namespace intel::dcap::poe::gen
