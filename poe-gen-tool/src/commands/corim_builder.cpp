/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "corim_builder.h"

#include <array>
#include <cstdint>

namespace intel::tools::poe {

namespace {

using cbor_helpers::CborItem;
using cbor_helpers::cbor_arr;
using cbor_helpers::cbor_bstr;
using cbor_helpers::cbor_encode_negint8;
using cbor_helpers::cbor_encode_negint16;
using cbor_helpers::cbor_map;
using cbor_helpers::cbor_tag;
using cbor_helpers::cbor_tstr;
using cbor_helpers::cbor_u;
using cbor_helpers::map_add;
using cbor_helpers::arr_push;

// Fixed CoMID tag-identity UUID for the Intel PoE profile.
// TODO(spec): replace with the officially assigned UUID once Intel's PoE
// CoRIM profile registers one. The bytes below are a placeholder generated
// once and committed deliberately so every PoE CoRIM produced by this tool
// is identifiable as belonging to the same tag-identity (per spec note
// "[PZ] Assign an UUID").
constexpr std::array<uint8_t, 16> kPoeTagIdUuid = {
    0x4F, 0x6E, 0x65, 0x49, 0x6E, 0x74, 0x65, 0x6C,
    0x50, 0x6F, 0x45, 0x43, 0x6F, 0x52, 0x49, 0x4D,
};
// Apply RFC 4122 v4/variant-1 nibbles at runtime so the CBOR consumer sees
// a syntactically-valid version-4 UUID.
inline std::array<uint8_t, 16> poe_tag_id() {
    auto u = kPoeTagIdUuid;
    u[6] = static_cast<uint8_t>((u[6] & 0x0FU) | 0x40U);  // version 4
    u[8] = static_cast<uint8_t>((u[8] & 0x3FU) | 0x80U);  // variant 10xx
    return u;
}

// DER encoding of OID 2.16.840.1.113741.1.13.2.6.1
// (Intel SGX Platform Manifest condition class-id)
constexpr std::array<uint8_t, 12> kClassOid = {
    0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x02, 0x06, 0x01
};
// DER encoding of OID 2.16.840.1.113741.1.5.3.6.10
// (PoE owner-endorsement class-id placeholder; final assignment pending)
constexpr std::array<uint8_t, 12> kEndorsementOid = {
    0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x4D, 0x01, 0x05, 0x03, 0x06, 0x0A
};

}  // namespace

CborItem build_protected_header_map(const std::vector<uint8_t>& kid_bytes,
                                    const std::string& signer_name,
                                    const std::string& url) {
    const size_t n = url.empty() ? 4UL : 5UL;
    CborItem map = cbor_map(n);

    // 1: -35  (alg-id ES384 / ECDSA P-384) — spec: hardcoded in first instance.
    map_add(map.get(), cbor_u(1), cbor_encode_negint8(34));  // -(34+1) = -35

    // 3: "application/rim+cbor"
    map_add(map.get(), cbor_u(3), cbor_tstr("application/rim+cbor"));

    // 4: kid (binary 48-byte SHA-384 of the signing public key)
    map_add(map.get(), cbor_u(4), cbor_bstr(kid_bytes));

    // 8: {0: {0: signer_name}}  (corim-meta → signer → signer-name)
    {
        CborItem signer_name_map = cbor_map(1);
        map_add(signer_name_map.get(), cbor_u(0), cbor_tstr(signer_name));

        CborItem signer_map = cbor_map(1);
        map_add(signer_map.get(), cbor_u(0), std::move(signer_name_map));

        map_add(map.get(), cbor_u(8), std::move(signer_map));
    }

    // 9: distribution_url  (optional, see TODO above)
    if (!url.empty()) {
        map_add(map.get(), cbor_u(9), cbor_tstr(url));
    }

    return map;
}

CborItem build_comid(const std::vector<uint8_t>& piid, const std::string& owner) {
    // ── tag-identity ({0: 37(uuid), 1: 1}) ──
    CborItem tag_identity = cbor_map(2);
    {
        const auto uuid = poe_tag_id();
        map_add(tag_identity.get(), cbor_u(0), cbor_tag(37, cbor_bstr(uuid)));
        map_add(tag_identity.get(), cbor_u(1), cbor_u(1));
    }

    // ── condition: environment {0:{0:#6.111(classOid)}} + measurement [{1:{-101:piid}}] ──
    CborItem cond_env = cbor_map(1);
    {
        CborItem class_map = cbor_map(1);
        map_add(class_map.get(), cbor_u(0), cbor_tag(111, cbor_bstr(kClassOid)));
        map_add(cond_env.get(), cbor_u(0), std::move(class_map));
    }

    CborItem cond_meas_list = cbor_arr(1);
    {
        CborItem mval = cbor_map(1);
        map_add(mval.get(), cbor_encode_negint8(100), cbor_bstr(piid));  // -101: piid

        CborItem meas_map = cbor_map(1);
        map_add(meas_map.get(), cbor_u(1), std::move(mval));
        arr_push(cond_meas_list.get(), std::move(meas_map));
    }

    // stateful-environment-record: [cond_env, cond_meas_list]
    CborItem stateful_env_rec = cbor_arr(2);
    arr_push(stateful_env_rec.get(), std::move(cond_env));
    arr_push(stateful_env_rec.get(), std::move(cond_meas_list));

    // conditions: [stateful_env_rec]
    CborItem conditions = cbor_arr(1);
    arr_push(conditions.get(), std::move(stateful_env_rec));

    // ── endorsement: environment {0:{0:#6.111(endorsementOid)}} + measurement [{1:{-400:owner}}] ──
    CborItem end_env = cbor_map(1);
    {
        CborItem class_map = cbor_map(1);
        map_add(class_map.get(), cbor_u(0), cbor_tag(111, cbor_bstr(kEndorsementOid)));
        map_add(end_env.get(), cbor_u(0), std::move(class_map));
    }

    CborItem end_meas_list = cbor_arr(1);
    {
        CborItem mval = cbor_map(1);
        map_add(mval.get(), cbor_encode_negint16(399), cbor_tstr(owner));  // -400: owner

        CborItem meas_map = cbor_map(1);
        map_add(meas_map.get(), cbor_u(1), std::move(mval));
        arr_push(end_meas_list.get(), std::move(meas_map));
    }

    // endorsed-triple-record: [end_env, end_meas_list]
    CborItem end_triple_rec = cbor_arr(2);
    arr_push(end_triple_rec.get(), std::move(end_env));
    arr_push(end_triple_rec.get(), std::move(end_meas_list));

    // endorsements: [end_triple_rec]
    CborItem endorsements = cbor_arr(1);
    arr_push(endorsements.get(), std::move(end_triple_rec));

    // conditional-endorsement-triple-record: [conditions, endorsements]
    CborItem triple_rec = cbor_arr(2);
    arr_push(triple_rec.get(), std::move(conditions));
    arr_push(triple_rec.get(), std::move(endorsements));

    // conditional-endorsement-triples: [triple_rec]
    CborItem cet = cbor_arr(1);
    arr_push(cet.get(), std::move(triple_rec));

    // triples: {10: cet}
    CborItem triples = cbor_map(1);
    map_add(triples.get(), cbor_u(10), std::move(cet));

    // CoMID: {1: tag_identity, 4: triples}
    CborItem comid = cbor_map(2);
    map_add(comid.get(), cbor_u(1), std::move(tag_identity));
    map_add(comid.get(), cbor_u(4), std::move(triples));

    return comid;
}

CborItem build_tagged_corim(std::time_t issue_ts, std::time_t exp_ts,
                             const std::vector<uint8_t>& piid,
                             const std::string& owner) {
    CborItem tags = cbor_arr(1);
    arr_push(tags.get(), build_comid(piid, owner));

    // rim-validity: { 0: time(not-before), 1: time(not-after) }
    // TBD :decide whether to encode these as raw uint epoch seconds (easiest for C/C++ consumers) or as RFC 3339 strings (more human-readable).
    CborItem validity = cbor_map(2);
    map_add(validity.get(), cbor_u(0), cbor_u(static_cast<uint64_t>(issue_ts)));
    map_add(validity.get(), cbor_u(1), cbor_u(static_cast<uint64_t>(exp_ts)));

    // profile: $profile-type-choice = uri / tagged-oid-type
    // TBD: We emit the URI form but it can be taggeed OID
    CborItem profile = cbor_tstr("2.16.840.1.113741.1.16.1");

    CborItem corim = cbor_map(4);
    map_add(corim.get(), cbor_u(0), cbor_tstr("Platform Ownership Endorsement"));
    map_add(corim.get(), cbor_u(1), std::move(tags));
    map_add(corim.get(), cbor_u(3), std::move(profile));
    map_add(corim.get(), cbor_u(4), std::move(validity));

    return cbor_tag(501, std::move(corim));
}

}  // namespace intel::tools::poe
