/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/input_type.h"

#include "quote_parser/quote_parser.h"

#include <cbor.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

// A pure structural predicate: true when the entire buffer decodes as a
// single, complete, well-formed CBOR item. Checking cbor_load's error code
// alone is not enough -- a Quote's first byte (its version, 3/4/5) is itself
// a complete one-byte CBOR unsigned-int item, so cbor_load would "succeed"
// after reading just that byte and ignore the rest of the buffer. Requiring
// the load to consume every byte rules that out.
[[nodiscard]] bool is_well_formed_cbor(const std::vector<std::byte>& bytes) {
    cbor_load_result result{};
    cbor_item_t* item = cbor_load(reinterpret_cast<cbor_data>(bytes.data()), bytes.size(), &result);

    const bool well_formed = item != nullptr && result.error.code == CBOR_ERR_NONE && result.read == bytes.size();

    if (item != nullptr) {
        cbor_decref(&item);
    }

    return well_formed;
}

[[nodiscard]] bool looks_like_quote_version(const std::vector<std::byte>& bytes) {
    if (bytes.size() < 2) {
        return false;
    }

    auto version = std::to_integer<uint16_t>(bytes[0]) | (std::to_integer<uint16_t>(bytes[1]) << 8);

    static constexpr std::array K_VALID_QUOTE_VERSIONS{
        static_cast<uint16_t>(shared::QuoteVersion::kSgxV3),
        static_cast<uint16_t>(shared::QuoteVersion::kTdxV4),
        static_cast<uint16_t>(shared::QuoteVersion::kTdxV5),
    };

    for (const auto valid_version : K_VALID_QUOTE_VERSIONS) {
        if (version == valid_version) {
            return true;
        }
    }

    return false;
}

}  // namespace

[[nodiscard]] std::optional<InputType> detect_input_type(const std::vector<std::byte>& bytes) {
    if (bytes.empty()) {
        return std::nullopt;
    }

    if (is_well_formed_cbor(bytes)) {
        return InputType::kCorim;
    }

    if (looks_like_quote_version(bytes)) {
        return InputType::kQuote;
    }

    return std::nullopt;
}

[[nodiscard]] std::optional<InputType> input_type_from_str(const std::string& type) {
    if (type == "poe") {
        return InputType::kCorim;
    }

    if (type == "quote") {
        return InputType::kQuote;
    }

    return std::nullopt;
}

[[nodiscard]] std::string input_type_to_str(InputType type) {
    switch (type) {
        case InputType::kCorim:
            return "poe";
        case InputType::kQuote:
            return "quote";
    }

    return "unknown";
}

}  // namespace intel::dcap::poe::eval
