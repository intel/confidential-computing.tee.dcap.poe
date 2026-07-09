/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor/cbor_corim_parser.h"

namespace intel::dcap::poe::eval_lib::cbor {

Env CorimParser::parse_environment(const CborValue& environment_cbor) {
    return Env{OID{environment_cbor[0][0].as_tag(CborTagId::kOid).as_bytes()}};
}

TagIdentity CorimParser::parse_tag_identity(const CborValue& tag_identity_cbor) {
    TagIdentity tag_identity;
    tag_identity.id      = tag_identity_cbor[0].as_tag(CborTagId::kUuid).as_bytes();
    tag_identity.version = tag_identity_cbor[1].as_uint32();
    return tag_identity;
}

Entity CorimParser::parse_entity(const CborValue& entity_cbor) {
    Entity entity;
    entity.name  = entity_cbor[0][0].as_string();
    entity.regId = entity_cbor[0][1].as_tag(CborTagId::kUri).as_string();
    for (const auto& role_item : entity_cbor[0][2].as_array()) {
        entity.roles.push_back(role_item.as_uint32());
    }
    return entity;
}

Hash CorimParser::parse_hash(const CborValue& hash_cbor) {
    return Hash{static_cast<HashAlg>(std::stoi(hash_cbor[0].as_string())), hash_cbor[1].as_bytes()};
}

Triple CorimParser::parse_triple(const CborValue& reference_triple_cbor) {
    Triple triple;
    triple.environment  = parse_environment(reference_triple_cbor[0]);
    triple.measurements = reference_triple_cbor[1][0][1];
    return triple;
}
}  // namespace intel::dcap::poe::eval_lib::cbor