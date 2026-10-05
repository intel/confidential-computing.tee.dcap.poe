/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_identifiers/parser.h"

#include "constants.h"
#include "format.h"
#include "utils.h"

#include <nlohmann/json.hpp>

#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

using OrderedJson = nlohmann::ordered_json;

[[noreturn]] void fail(std::string_view diagnostic) {
    throw IdentifiersParseError{std::string{diagnostic}};
}

OrderedJson parse_document(std::span<const std::byte> input) {
    try {
        return OrderedJson::parse(shared::bytes_as_string(input));
    } catch (const nlohmann::json::exception& error) {
        fail(shared::format("invalid JSON: {}", error.what()));
    }
}

const OrderedJson& require_field(const OrderedJson& document, std::string_view field_name) {
    const auto field = document.find(field_name);
    if (field != document.end()) return *field;

    std::string diagnostic{"missing '"};
    diagnostic.append(field_name);
    diagnostic.push_back('\'');
    fail(diagnostic);
}

void validate_syntax_version(const OrderedJson& document) {
    const auto& syntax_version = require_field(document, "syntaxVersion");
    if (!syntax_version.is_number_integer() || syntax_version != constants::kIdentifiersSyntaxVersion) {
        fail("invalid syntaxVersion");
    }
}

PlatformInstanceId parse_piid(const OrderedJson& document) {
    const auto& piid = require_field(document, "platformInstanceId");
    if (!piid.is_string()) fail("invalid platform instance ID");

    try {
        return PlatformInstanceId::parse(piid.get_ref<const std::string&>());
    } catch (const std::invalid_argument&) {
        fail("invalid platform instance ID");
    }
}

DeviceId parse_device_id(const OrderedJson& value) {
    if (!value.is_string()) fail("invalid device ID");

    try {
        return DeviceId::parse(value.get_ref<const std::string&>());
    } catch (const std::invalid_argument&) {
        fail("invalid device ID");
    }
}

std::optional<std::vector<DeviceId>> parse_device_ids(const OrderedJson& document) {
    const auto values = document.find("deviceIds");
    if (values == document.end()) return std::nullopt;
    if (!values->is_array()) fail("invalid device IDs");
    if (values->size() > PlatformIdentifiers::MAX_DEVICE_IDS) fail("invalid device ID count");

    std::vector<DeviceId> device_ids;
    device_ids.reserve(values->size());

    for (const auto& value : *values) {
        auto device_id = parse_device_id(value);
        device_ids.push_back(std::move(device_id));
    }

    return device_ids;
}

OrderedJson parse_extra_fields(const OrderedJson& document) {
    auto extra_fields = OrderedJson::object();
    for (const auto& item : document.items()) {
        if (item.key() == "syntaxVersion" || item.key() == "platformInstanceId" || item.key() == "deviceIds") {
            continue;
        }
        extra_fields[item.key()] = item.value();
    }
    return extra_fields;
}

}  // namespace

PlatformIdentifiers parse_identifiers(std::span<const std::byte> input) {
    auto document = parse_document(input);
    if (!document.is_object()) fail("invalid document shape");

    validate_syntax_version(document);
    auto piid         = parse_piid(document);
    auto device_ids   = parse_device_ids(document);
    auto extra_fields = parse_extra_fields(document);

    try {
        return make_platform_identifiers(std::move(piid), std::move(device_ids), std::move(extra_fields));
    } catch (const std::invalid_argument& error) {
        throw IdentifiersParseError{error.what()};
    }
}

}  // namespace intel::dcap::poe::gen
