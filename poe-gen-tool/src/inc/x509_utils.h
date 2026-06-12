/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/** File: x509_utils.h
 *
 * Small, OpenSSL-aware helpers shared across translation units that already
 * depend on OpenSSL. Kept separate from utility.h so the latter can remain
 * OpenSSL-header-free for consumers that don't need PKI primitives.
 */

#pragma once

#include <openssl/x509.h>

#include <optional>
#include <string>

namespace intel::tools::poe {

/**
 * Extract a field from an X.509 subject/issuer name by NID and return it as
 * UTF-8.
 *
 * Prefer this over `X509_NAME_get_text_by_NID` directly: this helper goes
 * through `ASN1_STRING_to_UTF8`, so multi-byte names (e.g. accented CNs,
 * CJK) are returned correctly instead of being silently truncated to the
 * original ASN.1 string-type encoding.
 *
 * Returns std::nullopt if `name` is null, the NID is not present, or the
 * conversion fails.
 */
[[nodiscard]] std::optional<std::string>
extract_x509_name_field(const X509_NAME* name, int nid);

}  // namespace intel::tools::poe
