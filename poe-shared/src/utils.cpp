/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "utils.h"

#include <span>

namespace intel::dcap::poe::shared {
namespace {

[[nodiscard]] int base64_value(const char character) noexcept {
    constexpr std::string_view BASE_64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const auto position                        = BASE_64_ALPHABET.find(character);
    return position == std::string_view::npos ? -1 : static_cast<int>(position);
}

[[nodiscard]] int hex_value(const char character) noexcept {
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

}  // namespace

std::span<const std::byte> string_as_bytes(std::string_view value) noexcept {
    if (value.empty()) return {};
    return std::as_bytes(std::span<const char>{value.data(), value.size()});
}

std::string_view bytes_as_string(std::span<const std::byte> bytes) noexcept {
    if (bytes.empty()) return {};
    return std::string_view{reinterpret_cast<const char*>(bytes.data()), bytes.size()};
}

std::string bytes_to_hex(std::span<const std::byte> bytes, bool uppercase) {
    std::string hex;
    hex.reserve(bytes.size() * 2);
    const char* digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    for (auto byte : bytes) {
        auto b = static_cast<unsigned char>(byte);
        hex += digits[(b >> 4) & 0x0F];
        hex += digits[b & 0x0F];
    }
    return hex;
}

std::optional<std::vector<std::byte>> decode_base64(const std::string_view encoded) {
    if (encoded.size() % 4U != 0U) {
        return std::nullopt;
    }

    const std::size_t quantum_count = encoded.size() / 4U;
    const std::size_t maximum_decoded_size = quantum_count * 3U;

    std::vector<std::byte> decoded;
    decoded.reserve(maximum_decoded_size);

    for (std::size_t index = 0; index < encoded.size(); index += 4U) {
        const bool last_quantum = index == encoded.size() - 4U;
        const int first         = base64_value(encoded[index]);
        const int second        = base64_value(encoded[index + 1U]);
        if (first < 0 || second < 0) {
            return std::nullopt;
        }

        const char third_character  = encoded[index + 2U];
        const char fourth_character = encoded[index + 3U];
        if (third_character == '=') {
            if (!last_quantum || fourth_character != '=' || (second & 0x0F) != 0) {
                return std::nullopt;
            }
            decoded.push_back(static_cast<std::byte>((first << 2) | (second >> 4)));
            continue;
        }

        const int third = base64_value(third_character);
        if (third < 0) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<std::byte>((first << 2) | (second >> 4)));
        decoded.push_back(static_cast<std::byte>((second << 4) | (third >> 2)));

        if (fourth_character == '=') {
            if (!last_quantum || (third & 0x03) != 0) {
                return std::nullopt;
            }
            continue;
        }

        const int fourth = base64_value(fourth_character);
        if (fourth < 0) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<std::byte>((third << 6) | fourth));
    }
    return decoded;
}

std::optional<std::vector<std::byte>> decode_hex(const std::string_view encoded) {
    if (encoded.size() % 2U != 0U) {
        return std::nullopt;
    }

    const std::size_t decoded_size = encoded.size() / 2U;
    std::vector<std::byte> decoded;
    if (decoded_size > decoded.max_size()) {
        return std::nullopt;
    }
    decoded.reserve(decoded_size);

    for (std::size_t index = 0; index + 1 < encoded.size(); index += 2U) {
        const int high = hex_value(encoded[index]);
        const int low  = hex_value(encoded[index + 1U]);
        if (high < 0 || low < 0) {
            return std::nullopt;
        }
        decoded.push_back(static_cast<std::byte>((high << 4) | low));
    }
    return decoded;
}

std::vector<std::uint8_t> to_uint8_bytes(const std::span<const std::byte> bytes) {
    std::vector<std::uint8_t> result;
    result.reserve(bytes.size());
    for (const std::byte byte : bytes) {
        result.push_back(std::to_integer<std::uint8_t>(byte));
    }
    return result;
}

}  // namespace intel::dcap::poe::shared
