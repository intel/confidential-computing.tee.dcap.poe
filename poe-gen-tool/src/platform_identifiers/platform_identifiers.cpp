/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_identifiers/platform_identifiers.h"

#include <stdexcept>
#include <string>
#include <unordered_set>
#include <utility>

namespace intel::dcap::poe::gen {

PlatformIdentifiers::PlatformIdentifiers(PlatformInstanceId piid, std::optional<std::vector<DeviceId>> device_ids,
                                         nlohmann::ordered_json extra_fields)
    : piid_{std::move(piid)}, device_ids_{std::move(device_ids)}, extra_fields_(std::move(extra_fields)) {}

PlatformIdentifiers make_platform_identifiers(PlatformInstanceId piid, std::optional<std::vector<DeviceId>> device_ids,
                                              nlohmann::ordered_json extra_fields) {
    if (device_ids.has_value()) {
        if (device_ids->empty() || device_ids->size() > PlatformIdentifiers::MAX_DEVICE_IDS) {
            throw std::invalid_argument{"invalid device ID count"};
        }

        std::unordered_set<std::string> seen;
        seen.reserve(device_ids->size());
        for (const auto& device_id : *device_ids) {
            if (!seen.emplace(device_id.text()).second) {
                throw std::invalid_argument{"duplicate device ID"};
            }
        }
    }

    if (!extra_fields.is_object() || extra_fields.contains("syntaxVersion") ||
        extra_fields.contains("platformInstanceId") || extra_fields.contains("deviceIds")) {
        throw std::invalid_argument{"invalid extra fields"};
    }

    return PlatformIdentifiers{std::move(piid), std::move(device_ids), std::move(extra_fields)};
}

const PlatformInstanceId& PlatformIdentifiers::piid() const & noexcept {
    return piid_;
}

std::optional<std::span<const DeviceId>> PlatformIdentifiers::device_ids() const & noexcept {
    if (!device_ids_.has_value()) return std::nullopt;
    return std::span<const DeviceId>{*device_ids_};
}

const nlohmann::ordered_json& PlatformIdentifiers::extra_fields() const & noexcept {
    return extra_fields_;
}

}  // namespace intel::dcap::poe::gen
