/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/quote_emitter.h"
#include "quote_parser/quote_parser.h"
#include "output_emitter.h"

#include <nlohmann/json.hpp>

#include <iostream>
#include <string_view>

namespace intel::dcap::poe::eval {

namespace {

[[nodiscard]] std::string_view tee_type_to_string(shared::TEEType type) {
    switch (type) {
        case shared::TEEType::kTdx:
            return "TDX";
        case shared::TEEType::kSgx:
            return "SGX";
        default:
            return "Unknown";
    }
}

// Field set shared by the JSON and human-readable emitters.
[[nodiscard]] nlohmann::ordered_json build_quote_fields(const shared::Quote& quote_data) {
    // clang-format off
    return {
        {"teeType", tee_type_to_string(quote_data.teeType)},
        {"quoteVersion", static_cast<std::uint16_t>(quote_data.version)},
        {"pckLeafSubject", quote_data.pckLeafSubject},
        {"platformInstanceId", quote_data.platformInstanceId},
        {"fmspc", quote_data.fmspc},
        {"pceId", quote_data.pceId},
        {"sgxType", quote_data.sgxType},
        {"cpuSvn", quote_data.cpuSvn},
        {"pceSvn", quote_data.pceSvn}
    };
    // clang-format on
}

}  // namespace

void emit_quote_json(const shared::Quote& quote_data) {
    const nlohmann::ordered_json fields = build_quote_fields(quote_data);

    nlohmann::ordered_json quote_output = {{"kind", "quote"}};
    for (const auto& [key, value] : fields.items()) {
        quote_output[key] = value;
    }

    shared::emit_output_json(quote_output);
}

void emit_quote_human_readable(const shared::Quote& quote_data) {
    shared::emit_output_human_readable("TEE Quote", build_quote_fields(quote_data));
}

}  // namespace intel::dcap::poe::eval
