/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::shared {

/**
 * The owning representations supported by typed whole-file reads.
 */
template <typename Content>
concept FileContent = std::same_as<Content, std::string> || std::same_as<Content, std::vector<std::byte>> ||
                      std::same_as<Content, std::vector<std::uint8_t>>;

inline constexpr std::size_t NO_FILE_SIZE_LIMIT = std::numeric_limits<std::size_t>::max();

/**
 * Reads bytes from path without returning more than max_size bytes.
 *
 * max_size is inclusive: content of exactly max_size bytes is accepted.
 * If not_empty is true, empty observed content is rejected. This is best-effort
 * current-content behavior rather than an atomic snapshot.
 *
 * @throws std::runtime_error if an I/O failure occurs, the observed content
 *         exceeds max_size, or not_empty is true and the content is empty.
 */
template <FileContent Content = std::vector<std::byte>>
[[nodiscard]] Content read_file(const std::filesystem::path& path, std::size_t max_size = NO_FILE_SIZE_LIMIT,
                                bool not_empty = false);

/**
 * Writes exact bytes to path, replacing any existing contents. A missing
 * destination is created; missing parent directories are not created.
 *
 * @throws std::runtime_error if an I/O failure occurs.
 */
void write_file(const std::filesystem::path& path, std::span<const std::byte> bytes);
void write_file(const std::filesystem::path& path, std::span<const std::uint8_t> bytes);
void write_file(const std::filesystem::path& path, std::string_view text);

}  // namespace intel::dcap::poe::shared
