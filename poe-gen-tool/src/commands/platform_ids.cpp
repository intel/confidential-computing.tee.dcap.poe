/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/platform_ids.h"

#include "file_utils.h"
#include "format.h"

#include <nlohmann/json.hpp>

#include <ctime>      // std::time_t, std::tm
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::gen {

std::vector<uint8_t> hex_to_bytes(std::string_view hex) {
    if (hex.size() % 2 != 0)
        throw std::invalid_argument("platformInstanceId hex string has odd length");
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        unsigned int byte = 0;
        for (size_t j = 0; j < 2; ++j) {
            const char c = hex[i + j];
            byte <<= 4;
            if (c >= '0' && c <= '9')      byte |= static_cast<unsigned>(c - '0');
            else if (c >= 'a' && c <= 'f') byte |= static_cast<unsigned>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') byte |= static_cast<unsigned>(c - 'A' + 10);
            else throw std::invalid_argument(shared::format("Invalid hex character: {}", c));
        }
        out.push_back(static_cast<uint8_t>(byte));
    }
    return out;
}

std::vector<uint8_t> decode_kid(const std::string& kid_hex) {
    if (kid_hex.size() != kKidLenBytes * 2) {
        throw std::invalid_argument(shared::format(
            "kid must be {} hex chars (SHA-384 of the signing public key); got {}",
            kKidLenBytes * 2, kid_hex.size()));
    }
    return hex_to_bytes(kid_hex);
}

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
    auto piid = hex_to_bytes(val.get<std::string>());
    if (piid.size() != kPiidLenLegacy && piid.size() != kPiidLenCoEV) {
        throw std::runtime_error(shared::format(
            "'platformInstanceId' must be {} bytes (legacy) or {} bytes (CoEV); got {} bytes",
            kPiidLenLegacy, kPiidLenCoEV, piid.size()));
    }
    return PlatformIdentifiers{std::move(piid)};
}

}  // namespace intel::dcap::poe::gen
