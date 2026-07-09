/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser_v4.h"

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

// Offset to `certification_data` field in relation to `body`
constexpr std::size_t CERTIFICATION_OFFSET = 636 + 128 - PAYLOAD_OFFSET;

}  // namespace

[[nodiscard]] std::span<const std::byte> extract_certification_data_v4(std::span<const std::byte> quote_bytes,
                                                                       std::size_t payload_offset) {
    if (quote_bytes.size() < payload_offset + CERTIFICATION_OFFSET) {
        throw InvalidFormatException("Missing bytes at certification data");
    }
    return quote_bytes.subspan(payload_offset + CERTIFICATION_OFFSET);
}

Quote parse_quote_v4(std::span<const std::byte> quote_bytes) {
    ByteReader reader(quote_bytes);

    std::uint32_t tee_type;
    if (!reader.read_u32_at(4, tee_type)) {
        throw InvalidFormatException("Missing bytes at quote header");
    }
    poe_debug("Quote tee type: 0x{:x}", tee_type);

    // Maybe validate tee_type

    auto certification_bytes = extract_certification_data_v4(quote_bytes, PAYLOAD_OFFSET);
    auto pem_chain           = parse_certification(certification_bytes);

    return Quote{
        .teeType            = static_cast<TEEType>(tee_type),
        .version            = QuoteVersion::kTdxV4,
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
