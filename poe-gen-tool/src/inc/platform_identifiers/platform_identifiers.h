/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "id_types.h"

#include <nlohmann/json.hpp>

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

namespace intel::dcap::poe::gen {

class PlatformIdentifiers;

[[nodiscard]] PlatformIdentifiers make_platform_identifiers(PlatformInstanceId piid,
                                                            std::optional<std::vector<DeviceId>> device_ids,
                                                            nlohmann::ordered_json extra_fields);

class PlatformIdentifiers final {
public:
    inline static constexpr std::size_t MAX_DEVICE_IDS = 1024;

    PlatformIdentifiers(const PlatformIdentifiers&)            = default;
    PlatformIdentifiers(PlatformIdentifiers&&)                 = default;
    PlatformIdentifiers& operator=(const PlatformIdentifiers&) = default;
    PlatformIdentifiers& operator=(PlatformIdentifiers&&)      = default;

    [[nodiscard]] const PlatformInstanceId& piid() const & noexcept;
    [[nodiscard]] const PlatformInstanceId& piid() const && noexcept = delete;
    [[nodiscard]] std::optional<std::span<const DeviceId>> device_ids() const & noexcept;
    [[nodiscard]] std::optional<std::span<const DeviceId>> device_ids() const && noexcept = delete;
    [[nodiscard]] const nlohmann::ordered_json& extra_fields() const & noexcept;
    [[nodiscard]] const nlohmann::ordered_json& extra_fields() const && noexcept = delete;

private:
    PlatformIdentifiers(PlatformInstanceId piid, std::optional<std::vector<DeviceId>> device_ids,
                        nlohmann::ordered_json extra_fields);

    PlatformInstanceId piid_;
    std::optional<std::vector<DeviceId>> device_ids_;
    nlohmann::ordered_json extra_fields_;

    friend PlatformIdentifiers make_platform_identifiers(PlatformInstanceId piid,
                                                         std::optional<std::vector<DeviceId>> device_ids,
                                                         nlohmann::ordered_json extra_fields);
};

}  // namespace intel::dcap::poe::gen
