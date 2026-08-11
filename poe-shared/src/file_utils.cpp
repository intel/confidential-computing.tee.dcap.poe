/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "file_utils.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>

namespace intel::dcap::poe::shared {

namespace {

[[nodiscard]] std::runtime_error file_error(std::string_view operation, const std::filesystem::path& path,
                                            std::string_view detail) {
    return std::runtime_error(std::string(operation) + ": " + std::string(detail) + ": " + path.string());
}

[[nodiscard]] std::vector<std::byte> read_file_impl(const std::filesystem::path& path, std::size_t max_size) {
    constexpr std::string_view READ_OPERATION = "read_file";
    constexpr std::size_t READ_CHUNK_SIZE     = 4096;

    std::ifstream file(path, std::ios::binary);
    if (!file) {
        throw file_error(READ_OPERATION, path, "failed to open file");
    }

    std::vector<std::byte> result;
    std::array<char, READ_CHUNK_SIZE> buffer{};

    while (result.size() < max_size) {
        const std::size_t requested = std::min(READ_CHUNK_SIZE, max_size - result.size());
        file.read(buffer.data(), static_cast<std::streamsize>(requested));

        const auto count = static_cast<std::size_t>(file.gcount());
        if (count > 0) {
            const auto* data = reinterpret_cast<const std::byte*>(buffer.data());
            result.insert(result.end(), data, data + count);
        }

        if (file.bad()) {
            throw file_error(READ_OPERATION, path, "I/O error while reading file");
        }
        if (count < requested) {
            if (file.eof()) {
                return result;
            }
            throw file_error(READ_OPERATION, path, "I/O error while reading file");
        }
    }

    file.read(buffer.data(), 1);
    if (file.gcount() > 0) {
        throw file_error(READ_OPERATION, path, "file exceeds the size limit");
    }
    if (file.bad() || !file.eof()) {
        throw file_error(READ_OPERATION, path, "I/O error while reading file");
    }
    return result;
}

void write_file_impl(const std::filesystem::path& path, std::span<const std::byte> bytes) {
    constexpr std::string_view WRITE_OPERATION = "write_file";

    std::ofstream file(path, std::ios::binary | std::ios::trunc);
    if (!file) {
        throw file_error(WRITE_OPERATION, path, "failed to open destination");
    }

    if (!bytes.empty()) {
        file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        if (!file) {
            throw file_error(WRITE_OPERATION, path, "I/O error while writing destination");
        }
    }

    file.close();
    if (!file) {
        throw file_error(WRITE_OPERATION, path, "failed to close destination");
    }
}

template <FileContent Content>
[[nodiscard]] Content from_bytes(std::vector<std::byte>& bytes) {
    if (bytes.empty()) {
        return {};
    }

    if constexpr (std::same_as<Content, std::vector<std::byte>>) {
        return bytes;
    } else if constexpr (std::same_as<Content, std::string>) {
        return {reinterpret_cast<const char*>(bytes.data()), bytes.size()};
    } else {
        const auto* data = reinterpret_cast<const std::uint8_t*>(bytes.data());
        return {data, data + bytes.size()};
    }
}

}  // namespace

template <FileContent Content>
Content read_file(const std::filesystem::path& path, std::size_t max_size, bool not_empty) {
    auto bytes = read_file_impl(path, max_size);
    if (not_empty && bytes.empty()) {
        throw file_error("read_file", path, "file is empty");
    }
    return from_bytes<Content>(bytes);
}

// Explicit template instantiation is required
template std::string read_file<std::string>(const std::filesystem::path&, std::size_t, bool);
template std::vector<std::byte> read_file<std::vector<std::byte>>(const std::filesystem::path&, std::size_t, bool);
template std::vector<std::uint8_t> read_file<std::vector<std::uint8_t>>(const std::filesystem::path&, std::size_t,
                                                                        bool);

void write_file(const std::filesystem::path& path, std::span<const std::byte> bytes) {
    write_file_impl(path, bytes);
}

void write_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes) {
    write_file_impl(path, std::as_bytes(bytes));
}

void write_file(const std::filesystem::path& path, std::string_view text) {
    write_file_impl(path, std::as_bytes(std::span<const char>(text.data(), text.size())));
}

}  // namespace intel::dcap::poe::shared
