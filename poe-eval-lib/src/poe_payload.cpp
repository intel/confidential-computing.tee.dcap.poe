/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "poe_payload.h"
#include "logging.h"
#include "cbor/cbor_corim_parser.h"
#include "cbor/cbor_exceptions.h"
#include "cbor/generic_cbor_parser.h"
#include <cstdio>

namespace intel::dcap::poe::eval_lib {

namespace {

void validate_no_authorized_by(const cbor::CborValue& measurement) {
    if (measurement.get(3).has_value()) {
        poe_throw_error<cbor::ParseException>("Forbidden 'authorized-by' (key 3) field detected in measurements");
    }
}

uint64_t cbor_get_time_epoch(const cbor::CborValue& time_tag) {
    if (!time_tag.is_tag()) {
        poe_throw_error<cbor::ParseException>("time value not a tag");
    }

    const auto& tag = time_tag.as_tag();
    if (tag.tag != 1) {
        poe_throw_error<cbor::ParseException>("time tag != 1 (got {})", tag.tag);
    }

    if (!tag.as_ref().is_uint()) {
        poe_throw_error<cbor::ParseException>("time value not uint");
    }

    return tag.as_ref().as_uint();
}

}  // namespace

PoeCondition PoeCondition::parse(const cbor::CborValue& val) {
    if (!val.is_object()) {
        poe_throw_error<cbor::ParseException>("Expected CBOR map for condition measurement-map");
    }

    validate_no_authorized_by(val);

    PoeCondition cond;
    const auto mval = val.get(1);
    if (!mval.has_value() || !mval->is_object()) {
        poe_throw_error<PiidMissingException>("Missing or malformed measurement-values in condition map");
    }

    const auto piid = mval->get(-101);
    if (!piid.has_value() || !piid->is_bytes()) {
        poe_throw_error<PiidMissingException>("PIID key (-101) missing or not bytes in condition map");
    }

    cond.piid = piid->as_bytes();
    return cond;
}

PoeEndorsement PoeEndorsement::parse(const cbor::CborValue& val) {
    if (!val.is_object()) {
        poe_throw_error<cbor::ParseException>("Expected CBOR map for endorsement measurement-map");
    }

    validate_no_authorized_by(val);

    PoeEndorsement end;
    const auto mval = val.get(1);
    if (!mval.has_value() || !mval->is_object()) {
        poe_throw_error<cbor::ParseException>("Missing measurement-values (key 1) in endorsement measurement-map");
    }

    const auto owner = mval->get(-401);
    if (!owner.has_value() || !owner->is_string()) {
        poe_throw_error<cbor::ParseException>("Missing owner-name (key -401) in endorsement measurement-map");
    }

    std::string owner_name = owner->as_string();
    if (owner_name.empty() || owner_name.size() > 1024) {
        poe_throw_error<cbor::ParseException>("Invalid owner-name length (must be 1..1024 bytes)");
    }

    end.ownerName = std::move(owner_name);
    return end;
}

PoeStatefulEnvironmentRecord PoeStatefulEnvironmentRecord::parse(const cbor::CborValue& val) {
    if (!val.is_array() || val.size() < 2) {
        poe_throw_error<cbor::ParseException>(
            "Invalid stateful-environment-record structure: expected array of size >= 2");
    }

    PoeStatefulEnvironmentRecord record;
    cbor::CorimParser parser;

    const auto env = val.get(0);
    if (!env.has_value()) {
        poe_throw_error<cbor::ParseException>("Missing environment inside stateful-environment-record");
    }
    record.environment = parser.parse_environment(*env);

    const auto measurements_array = val.get(1);
    if (!measurements_array.has_value() || !measurements_array->is_array()) {
        poe_throw_error<cbor::ParseException>("Expected measurements array inside stateful-environment-record");
    }

    for (const auto& item : measurements_array->as_array()) {
        record.measurements.push_back(PoeCondition::parse(item));
    }

    return record;
}

PoeEndorsedTripleRecord PoeEndorsedTripleRecord::parse(const cbor::CborValue& val) {
    if (!val.is_array() || val.size() < 2) {
        poe_throw_error<cbor::ParseException>("Invalid endorsed-triple-record structure: expected array of size >= 2");
    }

    PoeEndorsedTripleRecord record;
    cbor::CorimParser parser;

    const auto env = val.get(0);
    if (!env.has_value()) {
        poe_throw_error<cbor::ParseException>("Missing environment inside endorsed-triple-record");
    }
    record.environment = parser.parse_environment(*env);

    const auto measurements_array = val.get(1);
    if (!measurements_array.has_value() || !measurements_array->is_array()) {
        poe_throw_error<cbor::ParseException>("Expected measurements array inside endorsed-triple-record");
    }

    for (const auto& item : measurements_array->as_array()) {
        record.measurements.push_back(PoeEndorsement::parse(item));
    }

    return record;
}

PoeConditionalEndorsementTriple PoeConditionalEndorsementTriple::parse(const cbor::CborValue& val) {
    if (!val.is_array() || val.size() < 2) {
        poe_throw_error<cbor::ParseException>(
            "Invalid conditional-endorsement-triple structure: expected array of size >= 2");
    }

    PoeConditionalEndorsementTriple triple;

    const auto conditions_array = val.get(0);
    if (!conditions_array.has_value() || !conditions_array->is_array()) {
        poe_throw_error<cbor::ParseException>("Expected conditions array inside conditional-endorsement-triple");
    }
    for (const auto& item : conditions_array->as_array()) {
        triple.conditions.push_back(PoeStatefulEnvironmentRecord::parse(item));
    }

    const auto endorsements_array = val.get(1);
    if (!endorsements_array.has_value() || !endorsements_array->is_array()) {
        poe_throw_error<cbor::ParseException>("Expected endorsements array inside conditional-endorsement-triple");
    }
    for (const auto& item : endorsements_array->as_array()) {
        triple.endorsements.push_back(PoeEndorsedTripleRecord::parse(item));
    }

    return triple;
}

PoeTriplesMap PoeTriplesMap::parse(const cbor::CborValue& val) {
    if (!val.is_object()) {
        poe_throw_error<cbor::ParseException>("Expected CBOR map for triples-map");
    }

    PoeTriplesMap triples_map;

    const auto cond_end = val.get(10);
    if (!cond_end.has_value() || !cond_end->is_array()) {
        poe_throw_error<cbor::ParseException>(
            "conditional-endorsement-triples (key 10) is missing or malformed in triples-map");
    }

    for (const auto& item : cond_end->as_array()) {
        triples_map.conditionalEndorsementTriples.push_back(PoeConditionalEndorsementTriple::parse(item));
    }

    return triples_map;
}

PoeTagIdentity PoeTagIdentity::parse(const cbor::CborValue& val) {
    if (!val.is_object()) {
        poe_throw_error<cbor::ParseException>("Expected CBOR map for tag-identity");
    }

    PoeTagIdentity tag_identity;
    const auto id = val.get(0);
    if (!id.has_value()) {
        poe_throw_error<cbor::ParseException>("tag-id (key 0) is missing in tag-identity");
    }

    if (id->is_string()) {
        const auto& str = id->as_string();
        tag_identity.id.assign(reinterpret_cast<const uint8_t*>(str.data()),
                               reinterpret_cast<const uint8_t*>(str.data() + str.size()));
    } else if (id->is_bytes() && id->as_bytes().size() == 16) {
        tag_identity.id = id->as_bytes();
    } else {
        poe_throw_error<cbor::ParseException>(
            "Invalid tag-id type (expected text string or untagged 16-byte UUID/byte string)");
    }

    return tag_identity;
}

PoeCoMID PoeCoMID::parse(const cbor::CborValue& val) {
    if (!val.is_object()) {
        poe_throw_error<cbor::ParseException>("Expected CBOR map for CoMID");
    }

    PoeCoMID poe_comid;

    const auto tag_identity = val.get(1);
    if (!tag_identity.has_value()) {
        poe_throw_error<cbor::ParseException>("tag-identity (key 1) is missing in CoMID");
    }
    poe_comid.tagIdentity = PoeTagIdentity::parse(*tag_identity);

    const auto triples = val.get(4);
    if (!triples.has_value()) {
        poe_throw_error<cbor::ParseException>("triples (key 4) is missing in CoMID");
    }
    poe_comid.triples = PoeTriplesMap::parse(*triples);

    return poe_comid;
}

std::string PoePayload::format_uuid(const std::vector<uint8_t>& bytes) {
    if (bytes.size() != 16) {
        poe_throw_error<cbor::ParseException>("UUID bytes length must be 16, got {}", bytes.size());
    }
    char buf[37];
    std::snprintf(buf, sizeof(buf), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", bytes[0],
                  bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
                  bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]);
    return std::string(buf);
}

std::string PoePayload::get_id(const cbor::CborValue& payload_cbor) {
    const auto id_value = payload_cbor.get(0);
    if (!id_value.has_value()) {
        poe_throw_error<cbor::ParseException>("CoRIM id is missing");
    }
    if (id_value->is_string()) {
        return id_value->as_string();
    }
    if (id_value->is_bytes()) {
        return format_uuid(id_value->as_bytes());
    }
    poe_throw_error<cbor::ParseException>("CoRIM id is neither a text string nor a byte string");
}

cbor::CorimValidity PoePayload::get_validity(const cbor::CborValue& payload_cbor) {
    const auto validity = payload_cbor.get(4);
    if (!validity.has_value() || !validity->is_object()) {
        poe_throw_error<cbor::ParseException>("CoRIM rim-validity is missing or malformed");
    }

    const auto nbf_tag = validity->get(0);
    if (!nbf_tag.has_value()) {
        poe_throw_error<cbor::ParseException>("CoRIM rim-validity.not-before field is missing");
    }

    const auto naf_tag = validity->get(1);
    if (!naf_tag.has_value()) {
        poe_throw_error<cbor::ParseException>("CoRIM rim-validity.not-after field is missing");
    }

    cbor::CorimValidity rim_validity;

    try {
        rim_validity.notBefore = cbor_get_time_epoch(*nbf_tag);
    } catch (const cbor::ParseException& e) {
        poe_throw_error<cbor::ParseException>("CoRIM rim-validity.not-before field is malformed: {}", e.what());
    }

    try {
        rim_validity.notAfter = cbor_get_time_epoch(*naf_tag);
    } catch (const cbor::ParseException& e) {
        poe_throw_error<cbor::ParseException>("CoRIM rim-validity.not-after field is malformed: {}", e.what());
    }

    return rim_validity;
}

cbor::CborValue PoePayload::get_comid_cbor(const cbor::CborValue& payload_cbor) {
    const auto tags = payload_cbor.get(1);
    if (!tags.has_value() || !tags->is_array()) {
        poe_throw_error<PiidMissingException>("CoRIM tags array missing or malformed");
    }

    if (tags->size() != 1) {
        poe_throw_error<PiidMissingException>("CoRIM payload tags array must have exactly one element");
    }

    const auto comid_tag = tags->get(0);
    if (!comid_tag.has_value()) {
        poe_throw_error<PiidMissingException>("CoRIM payload tag is missing (get(0) failed)");
    }

    cbor::CborValue comid_cbor;
    if (!comid_tag->is_tag()) {
        poe_throw_error<PiidMissingException>(
            "CoRIM payload tag is not a tag (expected tag 506 wrapping a CBOR-serialized CoMID map)");
    }

    const auto& tag_obj = comid_tag->as_tag();
    if (tag_obj.tag != static_cast<uint64_t>(cbor::CborTagId::kComid)) {
        poe_throw_error<PiidMissingException>("CoRIM payload tag is not a CoMID (tag 506)");
    }
    cbor::GenericCborParser inner_cbor_parser;
    comid_cbor = inner_cbor_parser.parse(tag_obj.as_ref().as_bytes());

    return comid_cbor;
}

PoePayload PoePayload::parse(const cbor::CborValue& payload_cbor) {
    PoePayload payload;

    payload.id = get_id(payload_cbor);

    const auto profile_version = payload_cbor.get(3);
    if (!profile_version.has_value()) {
        poe_throw_error<cbor::ParseException>("CoRIM profile is missing");
    }
    const bool profile_is_tagged_uri = profile_version->is_tag();
    const auto& profile_value =
        profile_is_tagged_uri ? profile_version->as_tag(cbor::CborTagId::kUri) : *profile_version;
    payload.profile               = profile_value.as_string();
    payload.legacyProfileEncoding = !profile_is_tagged_uri;

    payload.rimValidity = get_validity(payload_cbor);

    cbor::CborValue comid_cbor = get_comid_cbor(payload_cbor);
    payload.poeComid           = PoeCoMID::parse(comid_cbor);

    return payload;
}

}  // namespace intel::dcap::poe::eval_lib
