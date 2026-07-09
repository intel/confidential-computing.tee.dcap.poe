/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "quote_parser/quote_parser.h"

#include "quote_parser/quote_parser_v3.h"
#include "quote_parser/quote_parser_v4.h"
#include "quote_parser/quote_parser_v5.h"

#include "quote_parser/byte_reader.h"
#include "logging.h"

#include "format.h"

#include <array>

namespace intel::dcap::poe::shared {

namespace {

[[nodiscard]] QuoteVersion determine_quote_version(std::span<const std::byte> quote_bytes) {
    std::uint16_t version = 0;

    if (!ByteReader(quote_bytes).read_u16_at(0, version)) {
        throw InvalidFormatException("Missing bytes at version");
    }

    for (auto v : std::array{QuoteVersion::kSgxV3, QuoteVersion::kTdxV4, QuoteVersion::kTdxV5}) {
        if (static_cast<std::uint16_t>(v) == version) {
            return v;
        }
    }

    throw UnsupportedQuoteVersionException(format("Unsupported quote version: {}", version));
}

}  // namespace

Quote parse_quote(std::span<const std::byte> quote_bytes) {
    QuoteVersion version = determine_quote_version(quote_bytes);

    poe_debug("Quote version: {}", static_cast<std::uint16_t>(version));

    switch (version) {
        case QuoteVersion::kSgxV3:
            try {
                return parse_quote_v3(quote_bytes);
            } catch (const InvalidFormatException& e) {
                throw InvalidFormatException(format("Failed to parse SGX Quote V3: {}", e.what()));
            }
            break;
        case QuoteVersion::kTdxV4:
            try {
                return parse_quote_v4(quote_bytes);
            } catch (const InvalidFormatException& e) {
                throw InvalidFormatException(format("Failed to parse TDX Quote V4: {}", e.what()));
            }
            break;
        case QuoteVersion::kTdxV5:
            try {
                return parse_quote_v5(quote_bytes);
            } catch (const InvalidFormatException& e) {
                throw InvalidFormatException(format("Failed to parse TDX Quote V5: {}", e.what()));
            }
            break;
    }

    throw std::runtime_error("Invalid quote version returned by determine_quote_version");
}

}  // namespace intel::dcap::poe::shared
