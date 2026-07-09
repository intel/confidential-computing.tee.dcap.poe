/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser_v5.h"

#include "logging.h"
#include "quote_parser/quote_parser_v3.h"
#include "quote_parser/quote_parser_v4.h"

#include "quote_parser/byte_reader.h"
#include "quote_parser/certification_parser.h"
#include "quote_parser/quote_parser.h"

#include <cstddef>
#include "format.h"

namespace intel::dcap::poe::shared {

namespace {

// Header size (header offset is always 0)
constexpr std::size_t HEADER_SIZE = 48;

// Offset to `body` field
constexpr std::size_t PAYLOAD_OFFSET = HEADER_SIZE + 2 + 4;

// Offset to `certification_data` field in relation to `body` for TDX 1.5
constexpr std::uint16_t AUTH_DATA_SIZE_OFFSET_V1_5 = 648 + 132;

// Offset to `certification_data` field in relation to `body` for TDX 1.5ex
constexpr std::uint16_t AUTH_DATA_SIZE_OFFSET_V1_5EX = 885 + 132;

[[nodiscard]] std::span<const std::byte> extract_certification_data_v5(std::span<const std::byte> quote_bytes,
                                                                       std::uint16_t body_type) {
    switch (body_type) {
        case 1:
            return extract_certification_data_v3(quote_bytes, PAYLOAD_OFFSET);
        case 2:
            return extract_certification_data_v4(quote_bytes, PAYLOAD_OFFSET);
        case 3:
            if (quote_bytes.size() < PAYLOAD_OFFSET + AUTH_DATA_SIZE_OFFSET_V1_5) {
                throw InvalidFormatException("Missing bytes at certification data");
            }
            return quote_bytes.subspan(PAYLOAD_OFFSET + AUTH_DATA_SIZE_OFFSET_V1_5);
        case 4:
            if (quote_bytes.size() < PAYLOAD_OFFSET + AUTH_DATA_SIZE_OFFSET_V1_5EX) {
                throw InvalidFormatException("Missing bytes at certification data");
            }
            return quote_bytes.subspan(PAYLOAD_OFFSET + AUTH_DATA_SIZE_OFFSET_V1_5EX);
        default:
            throw InvalidFormatException(format("Invalid body type: {}", body_type));
    }
}

}  // namespace

Quote parse_quote_v5(std::span<const std::byte> quote_bytes) {
    ByteReader reader(quote_bytes);

    std::uint32_t tee_type;
    if (!reader.read_u32_at(4, tee_type)) {
        throw InvalidFormatException("Missing bytes at quote header");
    }
    poe_debug("Quote tee type: 0x{:x}", tee_type);

    std::uint16_t body_type;
    if (!reader.read_u16_at(HEADER_SIZE, body_type)) {
        throw InvalidFormatException("Missing bytes at body type");
    }
    poe_debug("Quote v5 body type: {}", body_type);

    auto certification_bytes = extract_certification_data_v5(quote_bytes, body_type);
    auto pem_chain           = parse_certification(certification_bytes);

    return Quote{
        .teeType            = static_cast<TEEType>(tee_type),
        .version            = QuoteVersion::kTdxV5,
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
