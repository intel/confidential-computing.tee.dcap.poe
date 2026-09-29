/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "print/corim_emitter.h"
#include "output_emitter.h"

#include "openssl_chain.h"
#include "openssl_utils.h"
#include "utils.h"
#include "rfc3339.h"

#include "poe_corim_parser.h"

#include <chrono>

#include <optional>
#include <string>
#include <nlohmann/json.hpp>

namespace intel::dcap::poe::eval {

namespace {

// Display data derived from a CorimData's x5chain/kid, shared by the JSON and
// human-readable emitters.
struct CorimPrep {
    std::string kidHex;
    std::string leafCn;  // "N/A" if unresolved
    bool leafIsDebug;
    nlohmann::ordered_json subjectsJson;
};

[[nodiscard]] CorimPrep build_corim_prep(const eval_lib::CorimData& cd) {
    CorimPrep prep;
    prep.kidHex      = shared::bytes_to_hex(cd.kid);
    prep.leafCn      = shared::extract_leaf_cn(cd.x5chain).value_or("N/A");
    prep.leafIsDebug = prep.leafCn.rfind("[DEBUG]", 0) == 0;

    prep.subjectsJson = nlohmann::ordered_json::array();
    for (const auto& subject : shared::extract_subjects(cd.x5chain)) {
        if (subject.has_value()) {
            prep.subjectsJson.push_back(*subject);
        }
    }

    return prep;
}

}  // namespace

void emit_corim_json(const eval_lib::CorimData& cd) {
    const auto prep = build_corim_prep(cd);

    // clang-format off
    nlohmann::ordered_json corim_output = {
        {"kind", "poe"},
        {"alg", cd.algId},
        {"kid", prep.kidHex},
        {"x5chainSubjects", prep.subjectsJson},
        {"signerName", cd.signerName},
        {"leafCN", prep.leafCn},
        {"debug", prep.leafIsDebug},
        {"endorsementNotBefore", shared::format_rfc3339(cd.issuedAt)},
        {"endorsementNotAfter", shared::format_rfc3339(cd.expiresAt)},
        {"ownerName", cd.ownerName},
        {"platformInstanceId", cd.platformInstanceId}
    };
    // clang-format on

    shared::emit_output_json(corim_output);
}

void emit_corim_human_readable(const eval_lib::CorimData& cd) {
    const auto prep = build_corim_prep(cd);

    // clang-format off
    nlohmann::ordered_json corim_output = {
        {"alg", cd.algId},
        {"kid", prep.kidHex},
        {"x5chain subjects", prep.subjectsJson},
        {"signer-name", cd.signerName},
        {"leaf-CN", prep.leafCn},
        {"endorsement-validity", {
            {"not-before", shared::format_rfc3339(cd.issuedAt)},
            {"not-after", shared::format_rfc3339(cd.expiresAt)}
        }},
        {"CoMID payload", {
            {"ownerName", cd.ownerName},
            {"platformInstanceId", cd.platformInstanceId}
        }}
    };
    // clang-format on

    if (prep.leafIsDebug) {
        corim_output["debug"] = "yes ([DEBUG] leaf certificate)";
    }

    shared::emit_output_human_readable("Signed POE CoRIM", corim_output);
}

}  // namespace intel::dcap::poe::eval
