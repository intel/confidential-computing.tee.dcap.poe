/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <openssl/x509.h>

#include <string>
#include <stdexcept>
#include <cstdint>

namespace intel::dcap::poe::shared {

struct SgxExtensions {
    std::string platformInstanceId;
    std::string fmspc;
    std::string pceId;
    std::string sgxType;
    std::string cpuSvn;
    std::uint16_t pceSvn = 0;
};

class SgxExtensionException : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class SgxExtensionAbsentException : public SgxExtensionException {
public:
    using SgxExtensionException::SgxExtensionException;
};

class SgxExtensionMalformedException : public SgxExtensionException {
public:
    using SgxExtensionException::SgxExtensionException;
};

/**
 * Traverses the SGX leaf-certificate extension subtree (OID 1.2.840.113741.1.13.1),
 * parsing and extracting the platformInstanceId, fmspc, pceId, and sgxType.
 *
 * Returns SgxExtensions on success, or throws SgxExtensionException on failure.
 */
SgxExtensions parse_sgx_extensions(X509* cert);

}  // namespace intel::dcap::poe::shared
