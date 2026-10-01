/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/platform_ids.h"

#include "file_utils.h"
#include "format.h"

#include <nlohmann/json.hpp>

#include <stdexcept>
#include <string>

namespace intel::dcap::poe::gen {

PlatformIdentifiers parse_platform_identifiers(const std::string& path) {
    const auto input = shared::read_file<std::string>(
        path, static_cast<std::size_t>(kMaxJsonInputBytes));

    nlohmann::json doc;
    try {
        doc = nlohmann::json::parse(input);
    } catch (const nlohmann::json::parse_error& e) {
        throw std::runtime_error(shared::format("JSON parse error in '{}': {}", path, e.what()));
    }
    if (!doc.is_object()) {
        throw std::runtime_error(
            shared::format("Top-level JSON value in '{}' must be an object", path));
    }

    // Honour the documented `syntaxVersion` contract.
    if (doc.contains("syntaxVersion")) {
        const auto& sv = doc.at("syntaxVersion");
        if (!sv.is_number_integer()) {
            throw std::runtime_error(
                shared::format("'syntaxVersion' in '{}' must be an integer", path));
        }
        const int version = sv.get<int>();
        if (version > kMaxSupportedSyntaxVersion) {
            throw std::runtime_error(shared::format(
                "Unsupported syntaxVersion {} in '{}' (this build supports up to {})",
                version, path, kMaxSupportedSyntaxVersion));
        }
    }

    if (!doc.contains("platformInstanceId")) {
        throw std::runtime_error(shared::format("Missing 'platformInstanceId' in '{}'", path));
    }
    const auto& val = doc.at("platformInstanceId");
    if (!val.is_string()) {
        throw std::runtime_error(
            shared::format("'platformInstanceId' must be a string in '{}'", path));
    }

    try {
        return PlatformIdentifiers{PlatformInstanceId::parse(val.get<std::string>())};
    } catch (const std::invalid_argument& error) {
        throw std::runtime_error(shared::format(
            "Invalid 'platformInstanceId' in '{}': {}", path, error.what()));
    }
}

}  // namespace intel::dcap::poe::gen
