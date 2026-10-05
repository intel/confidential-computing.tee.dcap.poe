/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_identifiers/serializer.h"

#include "constants.h"
#include "utils.h"

#include <nlohmann/json.hpp>

#include <string>
#include <utility>

namespace intel::dcap::poe::gen {

std::vector<std::byte> serialize_platform_identifiers(const PlatformIdentifiers& identifiers) {
    nlohmann::ordered_json document = nlohmann::ordered_json::object();
    document["syntaxVersion"]       = constants::kIdentifiersSyntaxVersion;
    document["platformInstanceId"]  = std::string{identifiers.piid().text()};

    if (const auto device_ids = identifiers.device_ids(); device_ids.has_value()) {
        auto device_ids_json = nlohmann::ordered_json::array();
        for (const auto& device_id : *device_ids) {
            device_ids_json.push_back(std::string{device_id.text()});
        }
        document["deviceIds"] = std::move(device_ids_json);
    }

    for (const auto& field : identifiers.extra_fields().items()) {
        document[field.key()] = field.value();
    }

    std::string serialized = document.dump(2);
    serialized.push_back('\n');

    const auto bytes = shared::string_as_bytes(serialized);
    return {bytes.begin(), bytes.end()};
}

}  // namespace intel::dcap::poe::gen
