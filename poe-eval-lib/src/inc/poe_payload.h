/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "cbor/cbor_exceptions.h"
#include "cbor/corim.h"

#include <string>
#include <vector>

namespace intel::dcap::poe::eval_lib {

class PiidMissingException : public cbor::ParseException {
public:
    explicit PiidMissingException(const std::string& msg = "PIID key (-101) absent from CoRIM mval map")
        : cbor::ParseException(msg) {}
};

struct PoeCondition {
    std::vector<uint8_t> piid;

    static PoeCondition parse(const cbor::CborValue& val);
};

struct PoeEndorsement {
    std::string ownerName;

    static PoeEndorsement parse(const cbor::CborValue& val);
};

struct PoeStatefulEnvironmentRecord {
    cbor::Env environment;
    std::vector<PoeCondition> measurements;

    static PoeStatefulEnvironmentRecord parse(const cbor::CborValue& val);
};

struct PoeEndorsedTripleRecord {
    cbor::Env environment;
    std::vector<PoeEndorsement> measurements;

    static PoeEndorsedTripleRecord parse(const cbor::CborValue& val);
};

struct PoeConditionalEndorsementTriple {
    std::vector<PoeStatefulEnvironmentRecord> conditions;
    std::vector<PoeEndorsedTripleRecord> endorsements;

    static PoeConditionalEndorsementTriple parse(const cbor::CborValue& val);
};

struct PoeTriplesMap {
    std::vector<PoeConditionalEndorsementTriple> conditionalEndorsementTriples;

    static PoeTriplesMap parse(const cbor::CborValue& val);
};

struct PoeTagIdentity {
    std::vector<uint8_t> id;

    static PoeTagIdentity parse(const cbor::CborValue& val);
};

struct PoeCoMID {
    PoeTagIdentity tagIdentity;
    PoeTriplesMap triples;

    static PoeCoMID parse(const cbor::CborValue& val);
};

struct PoePayload {
    std::string id;
    std::string profile;
    bool legacyProfileEncoding = false;
    cbor::CorimValidity rimValidity;
    PoeCoMID poeComid;

    static PoePayload parse(const cbor::CborValue& payload_cbor);

private:
    static std::string get_id(const cbor::CborValue& payload_cbor);
    static std::string format_uuid(const std::vector<uint8_t>& bytes);
    static cbor::CorimValidity get_validity(const cbor::CborValue& payload_cbor);
    static cbor::CborValue get_comid_cbor(const cbor::CborValue& payload_cbor);
};

using PoeCorim = cbor::Corim<PoePayload>;
}  // namespace intel::dcap::poe::eval_lib
