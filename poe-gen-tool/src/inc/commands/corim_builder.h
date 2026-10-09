/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "cbor_helpers.h"

#include <ctime>
#include <span>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

/**
 * Build the COSE protected header map (not yet serialized to bstr).
 *
 *   { 1: -51,                          ; alg-id ESP384
 *     3: "application/rim+cbor",       ; content-type
 *     4: kid_bytes,                    ; kid (COSE Key Thumbprint, SHA-384, 48 B)
 *     15: { 1: signer_name },          ; CWT-Claims (iss); sole REQUIRED carrier
 *     ["tee.refresh-uri": #6.32(url)]  ; optional refresh URI (text label)
 *   }
 *
 * corim-meta (/8) is NOT emitted; CWT-Claims (RFC 9597, /15) is
 * the sole REQUIRED signer-metadata carrier. nbf/exp are forbidden by profile.
 * The refresh-uri uses a profile-private text label "tee.refresh-uri" carried
 * via the COSE protected header extension point and wrapped in tag 32 (uri).
 */
cbor_helpers::CborItem build_protected_header_map(std::span<const uint8_t> kid_bytes,
                                                   const std::string& signer_name,
                                                   const std::string& url);

/**
 * Build the CoMID structure for a single platform instance.
 */
cbor_helpers::CborItem build_comid(std::span<const uint8_t> piid, const std::string& owner);

/**
 * Build the tagged CoRIM payload #6.501({0:id, 1:[comid], 3:profile, 4:validity}).
 */
cbor_helpers::CborItem build_tagged_corim(std::time_t issue_ts, std::time_t exp_ts,
                                           std::span<const uint8_t> piid,
                                           const std::string& owner);

}  // namespace intel::dcap::poe::gen
