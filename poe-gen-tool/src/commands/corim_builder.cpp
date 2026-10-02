/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/corim_builder.h"

#include <array>
#include <cstdint>
#include <ctime>
#include <stdexcept>
#include <string>
#include <string_view>

namespace intel::dcap::poe::gen {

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
using cbor_helpers::serialize;
using cbor_helpers::sha384_truncated_uuidv8;

// OID 2.16.840.1.113741.1.13.2.6.1 (SGX Platform Manifest condition class-id).
constexpr std::array<uint8_t, 12> kClassOid = {
    0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x02, 0x06, 0x01
};
// OID 2.16.840.1.113741.1.13.2.12.1 (Intel Owner-Endorsement environment class v1).
constexpr std::array<uint8_t, 12> kEndorsementOid = {
    0x60, 0x86, 0x48, 0x01, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x02, 0x0C, 0x01
};

// time = #6.1(uint) epoch-based date-time (CDDL prelude, RFC 8949 §3.4.2).
// rim-validity: validity-map values are epoch-uint, NOT tdate.
CborItem cbor_time_epoch(std::time_t ts) {
    if (ts < 0) {
        throw std::runtime_error("rim-validity timestamp must be non-negative");
    }
    return cbor_tag(1, cbor_u(static_cast<uint64_t>(ts)));
}

// environment-map = {0: {0: #6.111(oid)}}
CborItem build_class_id_environment(const std::array<uint8_t, 12>& oid) {
    CborItem class_map = cbor_map(1);
    map_add(class_map.get(), cbor_u(0), cbor_tag(111, cbor_bstr(oid)));

    CborItem env = cbor_map(1);
    map_add(env.get(), cbor_u(0), std::move(class_map));
    return env;
}

// [env, [{0: mkey, 1: {key: val}}]] — shared shape for stateful-env/endorsed-triple-record.
CborItem build_env_with_measurement(CborItem env, std::string_view mkey,
                                CborItem meas_key, CborItem meas_val) {
    CborItem mval = cbor_map(1);
    map_add(mval.get(), std::move(meas_key), std::move(meas_val));

    CborItem meas_map = cbor_map(2);
    map_add(meas_map.get(), cbor_u(0), cbor_tstr(mkey));  // diagnostic mkey (SHOULD)
    map_add(meas_map.get(), cbor_u(1), std::move(mval));

    CborItem meas_list = cbor_arr(1);
    arr_push(meas_list.get(), std::move(meas_map));

    CborItem record = cbor_arr(2);
    arr_push(record.get(), std::move(env));
    arr_push(record.get(), std::move(meas_list));
    return record;
}

CborItem wrap_in_cbor_array(CborItem item) {
    CborItem arr = cbor_arr(1);
    arr_push(arr.get(), std::move(item));
    return arr;
}

// triples/4 = {10: [[conditions, endorsements]]}
CborItem build_triples(std::span<const uint8_t> piid, const std::string& owner) {
    CborItem conditions = wrap_in_cbor_array(build_env_with_measurement(
        build_class_id_environment(kClassOid),
        "tee.poe.platform-binding",
        cbor_encode_negint8(100),
        cbor_bstr(piid)));  // -101: tee.platform-instance-id

    CborItem endorsements = wrap_in_cbor_array(build_env_with_measurement(
        build_class_id_environment(kEndorsementOid),
        "tee.poe.ownership-claims",
        cbor_encode_negint16(400), cbor_tstr(owner)));          // -401: tee.owner-name

    CborItem triple_rec = cbor_arr(2);
    arr_push(triple_rec.get(), std::move(conditions));
    arr_push(triple_rec.get(), std::move(endorsements));

    CborItem triples = cbor_map(1);
    map_add(triples.get(), cbor_u(10), wrap_in_cbor_array(std::move(triple_rec)));
    return triples;
}

}  // namespace

CborItem build_protected_header_map(std::span<const uint8_t> kid_bytes,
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

    // 15: CWT-Claims (RFC 9597) — direct CBOR map; sole REQUIRED signer-metadata
    //     carrier (corim-meta /8 deliberately not emitted).
    //     Only the `iss` claim (=1) is populated; nbf/exp are forbidden by profile.
    {
        CborItem cwt_claims = cbor_map(1);
        map_add(cwt_claims.get(), cbor_u(1), cbor_tstr(signer_name));  // iss
        map_add(map.get(), cbor_u(15), std::move(cwt_claims));
    }

    // "tee.refresh-uri": #6.32(tstr)  — profile-private text label.
    // Carried via the `* cose-label => cose-value` extension point in
    // protected-corim-header-map. Placed after the integer keys per CDE
    // (RFC 8949 §4.2.1) encoding-length ordering: text label is longer than
    // the 1-byte integer keys above, so it sorts canonically last.
    if (!url.empty()) {
        map_add(map.get(), cbor_tstr("tee.refresh-uri"),
                cbor_tag(32, cbor_tstr(url)));  // 32 = URI (RFC 8949)
    }

    return map;
}

CborItem build_comid(std::span<const uint8_t> piid, const std::string& owner) {
    // Bootstrap: triples first, then tag-id = UUIDv8(SHA-384(CDE(triples))).
    CborItem triples = build_triples(piid, owner);
    const auto tag_uuid = sha384_truncated_uuidv8(triples.get());

    // tag-identity: {0: untagged bstr .size 16}. tag-version/1 withdrawn.
    CborItem tag_identity = cbor_map(1);
    map_add(tag_identity.get(), cbor_u(0), cbor_bstr(tag_uuid));

    CborItem comid = cbor_map(2);
    map_add(comid.get(), cbor_u(1), std::move(tag_identity));
    map_add(comid.get(), cbor_u(4), std::move(triples));
    return comid;
}

CborItem build_tagged_corim(std::time_t issue_ts, std::time_t exp_ts,
                             std::span<const uint8_t> piid,
                             const std::string& owner) {
    const auto comid_bytes = serialize(build_comid(piid, owner));

    auto build_corim_map = [&](const std::array<uint8_t, 16>* id) -> CborItem {
        CborItem tags = cbor_arr(1);
        arr_push(tags.get(), cbor_tag(506, cbor_bstr(comid_bytes)));  // 506 = concise-mid-tag

        CborItem validity = cbor_map(2);
        map_add(validity.get(), cbor_u(0), cbor_time_epoch(issue_ts));
        map_add(validity.get(), cbor_u(1), cbor_time_epoch(exp_ts));

        CborItem corim = cbor_map(id ? 4 : 3);
        if (id) {
            map_add(corim.get(), cbor_u(0), cbor_bstr(*id));
        }
        map_add(corim.get(), cbor_u(1), std::move(tags));
        map_add(corim.get(), cbor_u(3),
                cbor_tag(32, cbor_tstr("tag:intel.com,2026:tee.poe#1.0")));  // 32 = URI (RFC 8949), matches base $profile-type-choice
        map_add(corim.get(), cbor_u(4), std::move(validity));
        return corim;
    };

    CborItem unidentified = cbor_tag(501, build_corim_map(nullptr));  // 501 = corim
    const auto corim_id  = sha384_truncated_uuidv8(unidentified.get());

    return cbor_tag(501, build_corim_map(&corim_id));
}

}  // namespace intel::dcap::poe::gen
