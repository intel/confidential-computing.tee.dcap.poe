/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "cbor_helpers.h"

#include <ctime>
#include <string>
#include <vector>

namespace intel::tools::poe {

/**
 * Build the COSE protected header map (not yet serialized to bstr).
 *
 *   { 1: -35,                        ; alg-id ES384
 *     3: "application/rim+cbor",     ; content-type
 *     4: kid_bytes,                  ; kid (SHA-384 of signing key, 48 bytes)
 *     8: {0:{0:signer_name}},        ; corim-meta → signer → signer-name
 *     [9: url] }                     ; corim-distribution-point-url (optional)
 *
 * TODO(spec): the COSE header label for `corim-distribution-point-url` is TBD in the spec. We pick 9 here arbitrarily as an unused small integer label, but this may need to be updated once the spec defines the label.
 */
cbor_helpers::CborItem build_protected_header_map(const std::vector<uint8_t>& kid_bytes,
                                                   const std::string& signer_name,
                                                   const std::string& url);

/**
 * Build the CoMID structure for a single platform instance.
 */
cbor_helpers::CborItem build_comid(const std::vector<uint8_t>& piid, const std::string& owner);

/**
 * Build the tagged CoRIM payload #6.501({0:id, 1:[comid], 3:profile, 4:validity}).
 */
cbor_helpers::CborItem build_tagged_corim(std::time_t issue_ts, std::time_t exp_ts,
                                           const std::vector<uint8_t>& piid,
                                           const std::string& owner);

}  // namespace intel::tools::poe
