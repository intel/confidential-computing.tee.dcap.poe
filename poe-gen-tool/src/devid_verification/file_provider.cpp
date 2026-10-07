/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "devid_verification/file_provider.h"

#include "constants.h"
#include "file_utils.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace intel::dcap::poe::gen {

namespace {

[[nodiscard]] std::string render_line(std::string_view line) {
    constexpr std::size_t RENDERED_LINE_LIMIT = 256U;
    constexpr std::size_t ELLIPSIS_SIZE       = 3U;
    constexpr std::string_view HEX            = "0123456789abcdef";

    std::string rendered;
    rendered.reserve(std::min(line.size(), RENDERED_LINE_LIMIT));
    std::size_t safe_prefix_size = 0;

    for (const auto byte : line) {
        const auto value = static_cast<unsigned char>(byte);
        const auto token_size =
            value >= 0x20U && value <= 0x7EU ? (value == static_cast<unsigned char>('\\') ? 2U : 1U) : 4U;

        if (rendered.size() + token_size > RENDERED_LINE_LIMIT) {
            rendered.resize(safe_prefix_size);
            rendered += "...";
            return rendered;
        }

        if (value >= 0x20U && value <= 0x7EU) {
            if (value == static_cast<unsigned char>('\\'))
                rendered += "\\\\";
            else
                rendered.push_back(static_cast<char>(value));
        } else {
            rendered += "\\x";
            rendered.push_back(HEX[value >> 4U]);
            rendered.push_back(HEX[value & 0x0FU]);
        }
        if (rendered.size() <= RENDERED_LINE_LIMIT - ELLIPSIS_SIZE) safe_prefix_size = rendered.size();
    }

    return rendered;
}

[[nodiscard]] bool is_canonical_device_id(std::string_view text) noexcept {
    if (text.size() != 32U) return false;

    for (const auto character : text) {
        if (!((character >= '0' && character <= '9') || (character >= 'A' && character <= 'F'))) return false;
    }
    return true;
}

[[nodiscard]] FileProviderError invalid_inventory_line(std::size_t line_number, std::string_view raw) {
    return FileProviderError{ExitCode::Input,
                             "invalid inventory line " + std::to_string(line_number) + ": " + render_line(raw)};
}

[[nodiscard]] std::vector<std::string_view> parse_inventory_lines(std::string_view content) {
    std::vector<std::string_view> entries;
    std::size_t line_start  = 0;
    std::size_t line_number = 1;
    std::string_view previous;

    while (line_start < content.size()) {
        const auto line_end = content.find('\n', line_start);
        const auto end      = line_end == std::string_view::npos ? content.size() : line_end;
        const auto raw      = content.substr(line_start, end - line_start);

        if (raw.empty() || raw.front() != '#') {
            auto trimmed = raw;
            while (!trimmed.empty() && std::isspace(static_cast<unsigned char>(trimmed.back())) != 0) {
                trimmed.remove_suffix(1);
            }
            if (!trimmed.empty()) {
                if (!is_canonical_device_id(trimmed) || (!previous.empty() && trimmed < previous)) {
                    throw invalid_inventory_line(line_number, raw);
                }
                entries.push_back(trimmed);
                previous = trimmed;
            }
        }

        if (line_end == std::string_view::npos) break;
        line_start = line_end + 1;
        ++line_number;
    }

    return entries;
}

[[nodiscard]] std::string read_inventory_file(const std::filesystem::path& path) {
    if (path.empty()) {
        throw FileProviderError{ExitCode::Input, "trusted device-ID inventory path is empty"};
    }

    try {
        return shared::read_file<std::string>(path, constants::kMaxDeviceIdInventoryBytes);
    } catch (const std::runtime_error& error) {
        throw FileProviderError{ExitCode::Operational,
                                std::string{"failed to read trusted device-ID inventory: "} + error.what()};
    }
}

}  // namespace

FileProviderError::FileProviderError(ExitCode exit_code, std::string diagnostic)
    : std::runtime_error(std::move(diagnostic)), exit_code_(exit_code) {}

std::vector<bool> FileProvider::verify(std::span<const DeviceId> device_ids) const {
    const auto content = read_inventory_file(path);
    const auto entries = parse_inventory_lines(content);

    std::vector<bool> memberships;
    memberships.reserve(device_ids.size());
    for (const auto& device_id : device_ids) {
        const auto found = std::lower_bound(entries.begin(), entries.end(), device_id.text());
        memberships.push_back(found != entries.end() && *found == device_id.text());
    }
    return memberships;
}

}  // namespace intel::dcap::poe::gen
