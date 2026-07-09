/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstdint>
#include <span>

namespace intel::dcap::poe::shared {

class ByteReader {
    std::span<const std::byte> bytes_;
    std::size_t offset_ = 0;

public:
    explicit ByteReader(std::span<const std::byte> bytes_in) : bytes_(bytes_in) {}

    [[nodiscard]] std::size_t remaining() const;
    [[nodiscard]] std::span<const std::byte> remaining_bytes() const;

    [[nodiscard]] bool skip(std::size_t len);
    [[nodiscard]] bool set_offset(std::size_t off);

    [[nodiscard]] bool read_u16_at(std::size_t off, std::uint16_t& out);
    [[nodiscard]] bool read_u32_at(std::size_t off, std::uint32_t& out);
    [[nodiscard]] bool read_span_at(std::size_t off, std::size_t len, std::span<const std::byte>& out_span);
    [[nodiscard]] bool read_u16(std::uint16_t& out);
    [[nodiscard]] bool read_u32(std::uint32_t& out);
    [[nodiscard]] bool read_span(std::size_t len, std::span<const std::byte>& out_span);
};

}  // namespace intel::dcap::poe::shared
