/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "openssl_utils.h"

#include <openssl/evp.h>

#include <cstddef>
#include <ctime>
#include <memory>
#include <string>
#include <vector>

namespace intel::dcap::poe::test {

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

inline constexpr std::time_t TEST_CERTIFICATE_TIME = 1781265600;

[[nodiscard]] EvpPkeyPtr generate_key();

void add_x509_extension(X509* certificate, int nid, const char* value);

[[nodiscard]] shared::X509Ptr create_self_signed_cert(const std::string& cn, EVP_PKEY* key, bool is_ca = false,
                                                      long not_before_offset = -3600,
                                                      long not_after_offset  = 3600 * 24);

[[nodiscard]] shared::X509Ptr create_signed_cert(const std::string& cn, EVP_PKEY* subject_key, X509* issuer_cert,
                                                 EVP_PKEY* issuer_key, bool is_ca = false,
                                                 long not_before_offset = -3600, long not_after_offset = 3600 * 24);

[[nodiscard]] std::vector<std::byte> cert_to_der(X509* cert);

}  // namespace intel::dcap::poe::test
