/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

// Shared helpers for command tests that round-trip the ctx envelope through
// disk + libcbor: raw byte I/O, ctx CBOR builder, and an ephemeral leaf cert.

#pragma once

#include "pem_test_helpers.h"

#include "cbor_helpers.h"

#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace intel::tools::poe::test_helpers {

namespace fs = std::filesystem;

inline std::vector<uint8_t> read_all(const fs::path& p) {
    std::ifstream ifs(p, std::ios::binary | std::ios::ate);
    const auto sz = static_cast<std::size_t>(ifs.tellg());
    ifs.seekg(0);
    std::vector<uint8_t> out(sz);
    ifs.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(sz));
    return out;
}

inline void write_all(const fs::path& p, const std::vector<uint8_t>& bytes) {
    std::ofstream ofs(p, std::ios::binary | std::ios::trunc);
    ofs.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
}

// Build a ctx envelope CBOR map: {0: prot, 1: pay [, 2: x5chain]}.
inline std::vector<uint8_t> build_ctx(const std::vector<uint8_t>& prot,
                                      const std::vector<uint8_t>& pay,
                                      const std::vector<std::vector<uint8_t>>& x5chain) {
    using namespace cbor_helpers;
    auto m = cbor_map(x5chain.empty() ? 2 : 3);
    map_add(m.get(), cbor_u(0), cbor_bstr(prot));
    map_add(m.get(), cbor_u(1), cbor_bstr(pay));
    if (!x5chain.empty()) {
        auto arr = cbor_arr(x5chain.size());
        for (const auto& d : x5chain) arr_push(arr.get(), cbor_bstr(d));
        map_add(m.get(), cbor_u(2), std::move(arr));
    }
    return serialize(std::move(m));
}

inline std::vector<uint8_t> cert_to_der(X509* cert) {
    const int len = i2d_X509(cert, nullptr);
    std::vector<uint8_t> der(static_cast<std::size_t>(len));
    uint8_t* p = der.data();
    i2d_X509(cert, &p);
    return der;
}

struct EphemeralCert {
    PkeyPtr               key;
    X509Ptr               cert;
    std::vector<uint8_t>  der;
};

inline EphemeralCert make_ephemeral_cert(const std::string& cn  = "PoE-Test-Cert",
                               const char*        curve = "P-384") {
    EphemeralCert out;
    out.key  = make_ec_key(curve);
    out.cert = make_cert(cn, out.key.get());
    out.der  = cert_to_der(out.cert.get());
    return out;
}

// Stable protected header / payload bytes used by all COSE Sign1 round-trip
// tests. kProt encodes {1: -35} (alg = ES384); kPay is the empty map.
inline const std::vector<uint8_t> kProt = {0xA1, 0x01, 0x38, 0x22};
inline const std::vector<uint8_t> kPay  = {0xA0};

}  // namespace intel::tools::poe::test_helpers
