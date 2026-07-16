/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "platform_ids.h"

#include <nlohmann/json.hpp>

#include <ctime>      // std::time_t, std::tm
#include <filesystem>
#include <fstream>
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
            else throw std::invalid_argument(std::string("Invalid hex character: ") + c);
        }
        out.push_back(static_cast<uint8_t>(byte));
    }
    return out;
}

std::vector<uint8_t> decode_kid(const std::string& kid_hex) {
    if (kid_hex.size() != kKidLenBytes * 2) {
        throw std::invalid_argument(
            "kid must be " + std::to_string(kKidLenBytes * 2) +
            " hex chars (SHA-384 of the signing public key); got " +
            std::to_string(kid_hex.size()));
    }
    return hex_to_bytes(kid_hex);
}

PlatformIdentifiers parse_platform_identifiers(const std::string& path) {
    std::error_code ec;
    const auto file_size = std::filesystem::file_size(path, ec);
    if (ec) {
        throw std::runtime_error("Cannot stat input file '" + path + "': " + ec.message());
    }
    if (file_size > kMaxJsonInputBytes) {
        throw std::runtime_error("Input file '" + path + "' is too large (" +
            std::to_string(file_size) + " bytes; limit " +
            std::to_string(kMaxJsonInputBytes) + ")");
    }

    std::ifstream f(path);
    if (!f) throw std::runtime_error("Cannot open input file '" + path + "'");

    nlohmann::json doc;
    try {
        f >> doc;
    } catch (const nlohmann::json::parse_error& e) {
        throw std::runtime_error(
            std::string("JSON parse error in '") + path + "': " + e.what());
    }
    if (!doc.is_object()) {
        throw std::runtime_error("Top-level JSON value in '" + path + "' must be an object");
    }

    // Honour the documented `syntaxVersion` contract.
    if (doc.contains("syntaxVersion")) {
        const auto& sv = doc.at("syntaxVersion");
        if (!sv.is_number_integer()) {
            throw std::runtime_error("'syntaxVersion' in '" + path + "' must be an integer");
        }
        const int version = sv.get<int>();
        if (version > kMaxSupportedSyntaxVersion) {
            throw std::runtime_error(
                "Unsupported syntaxVersion " + std::to_string(version) +
                " in '" + path + "' (this build supports up to " +
                std::to_string(kMaxSupportedSyntaxVersion) + ")");
        }
    }

    if (!doc.contains("platformInstanceId")) {
        throw std::runtime_error("Missing 'platformInstanceId' in '" + path + "'");
    }
    const auto& val = doc.at("platformInstanceId");
    if (!val.is_string()) {
        throw std::runtime_error("'platformInstanceId' must be a string in '" + path + "'");
    }
    auto piid = hex_to_bytes(val.get<std::string>());
    if (piid.size() != kPiidLenLegacy && piid.size() != kPiidLenCoEV) {
        throw std::runtime_error(
            "'platformInstanceId' must be " + std::to_string(kPiidLenLegacy) +
            " bytes (legacy) or " + std::to_string(kPiidLenCoEV) +
            " bytes (CoEV); got " + std::to_string(piid.size()) + " bytes");
    }
    return PlatformIdentifiers{std::move(piid)};
}

}  // namespace intel::dcap::poe::gen
