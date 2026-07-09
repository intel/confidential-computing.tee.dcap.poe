/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/byte_reader.h"

#include <cstddef>

namespace intel::dcap::poe::shared {

[[nodiscard]] std::size_t ByteReader::remaining() const {
    return bytes_.size() - offset_;
}

[[nodiscard]] std::span<const std::byte> ByteReader::remaining_bytes() const {
    return bytes_.subspan(offset_);
}

[[nodiscard]] bool ByteReader::read_u16_at(std::size_t off, std::uint16_t& out) {
    if (bytes_.size() < off + sizeof(out)) {
        return false;
    }

    out = static_cast<std::uint16_t>(
        std::to_integer<std::uint16_t>(bytes_[off]) |
        (std::to_integer<std::uint16_t>(bytes_[off + 1]) << 8));

    return true;
}

[[nodiscard]] bool ByteReader::read_u32_at(std::size_t off, std::uint32_t& out) {
    if (bytes_.size() < off + sizeof(out)) {
        return false;
    }

    out = std::to_integer<std::uint32_t>(bytes_[off]) | (std::to_integer<std::uint32_t>(bytes_[off + 1]) << 8) |
          (std::to_integer<std::uint32_t>(bytes_[off + 2]) << 16) |
          (std::to_integer<std::uint32_t>(bytes_[off + 3]) << 24);

    return true;
}

[[nodiscard]] bool ByteReader::read_span_at(std::size_t off, std::size_t len, std::span<const std::byte>& out_span) {
    if (bytes_.size() < off + len) {
        return false;
    }

    out_span = bytes_.subspan(off, len);

    return true;
}

[[nodiscard]] bool ByteReader::read_u16(std::uint16_t& out) {
    if (!read_u16_at(offset_, out)) {
        return false;
    }

    offset_ += sizeof(out);

    return true;
}

[[nodiscard]] bool ByteReader::read_u32(std::uint32_t& out) {
    if (!read_u32_at(offset_, out)) {
        return false;
    }

    offset_ += sizeof(out);

    return true;
}

[[nodiscard]] bool ByteReader::read_span(std::size_t len, std::span<const std::byte>& out_span) {
    if (!read_span_at(offset_, len, out_span)) {
        return false;
    }

    offset_ += len;

    return true;
}

[[nodiscard]] bool ByteReader::set_offset(std::size_t off) {
    if (bytes_.size() < off) {
        return false;
    }

    offset_ = off;
    return true;
}

[[nodiscard]] bool ByteReader::skip(std::size_t len) {
    if (remaining() < len) {
        return false;
    }

    offset_ += len;

    return true;
}

}  // namespace intel::dcap::poe::shared
