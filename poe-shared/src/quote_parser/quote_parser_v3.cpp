/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser_v3.h"

#include "quote_parser/byte_reader.h"
#include "quote_parser/certification_parser.h"
#include "logging.h"
#include "quote_parser/quote_parser.h"

#include <cstddef>

namespace intel::dcap::poe::shared {

namespace {

// Header size (header offset is always 0)
constexpr std::size_t HEADER_SIZE = 48;

// Offset to `body` field
constexpr std::size_t PAYLOAD_OFFSET = HEADER_SIZE;

// Offset of `auth_data_size` field in relation to `body`
constexpr std::uint16_t AUTH_DATA_SIZE_OFFSET = 436 + 576 - PAYLOAD_OFFSET;

}  // namespace

[[nodiscard]] std::span<const std::byte> extract_certification_data_v3(std::span<const std::byte> quote_bytes,
                                                                       std::size_t payload_offset) {
    ByteReader reader(quote_bytes);

    if (!reader.set_offset(payload_offset + AUTH_DATA_SIZE_OFFSET)) {
        throw InvalidFormatException("Missing bytes at inner auth data size");
    }

    std::uint16_t auth_data_size = 0;
    if (!reader.read_u16(auth_data_size)) {
        throw InvalidFormatException("Missing bytes at inner auth data size");
    }

    if (!reader.skip(auth_data_size)) {
        throw InvalidFormatException("Missing bytes at inner auth data");
    }

    return reader.remaining_bytes();
}

Quote parse_quote_v3(std::span<const std::byte> quote_bytes) {
    ByteReader reader(quote_bytes);

    std::uint32_t tee_type;
    if (!reader.read_u32_at(4, tee_type)) {
        throw InvalidFormatException("Missing bytes at quote header");
    }
    poe_debug("Quote tee type: 0x{:x}", tee_type);

    // Maybe validate tee_type

    auto certification_bytes = extract_certification_data_v3(quote_bytes, HEADER_SIZE);
    auto pem_chain           = parse_certification(certification_bytes);

    return Quote{
        .teeType            = static_cast<TEEType>(tee_type),
        .version            = QuoteVersion::kSgxV3,
        .pckLeafSubject     = pem_chain.pckLeafSubject,
        .platformInstanceId = pem_chain.platformInstanceId,
        .fmspc              = pem_chain.fmspc,
        .pceId              = pem_chain.pceId,
        .sgxType            = pem_chain.sgxType,
        .cpuSvn             = pem_chain.cpuSvn,
        .pceSvn             = pem_chain.pceSvn,
    };
}

}  // namespace intel::dcap::poe::shared
