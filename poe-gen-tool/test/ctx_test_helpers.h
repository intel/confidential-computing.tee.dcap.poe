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
#include "constants.h"

#include <gtest/gtest.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen::test_helpers {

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

// Build a ctx envelope: #6.kPoeCtxTag({1:syntax_ver, 2:tool_ver, 3:pay, 4:prot[, 5:x5chain]}).
// `syntax_ver` and `tool_ver` default to the constants the tool itself emits;
// negative tests can override them to drive the version-mismatch path.
inline std::vector<uint8_t> build_ctx(const std::vector<uint8_t>& prot,
                                      const std::vector<uint8_t>& pay,
                                      const std::vector<std::vector<uint8_t>>& x5chain = {},
                                      std::uint64_t syntax_ver = constants::kCtxSyntaxVersion,
                                      std::string_view tool_ver = constants::kToolVersion) {
    using namespace cbor_helpers;
    const std::size_t entry_count = x5chain.empty() ? 4 : 5;
    auto inner_map = cbor_map(entry_count);
    map_add(inner_map.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(syntax_ver));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(tool_ver));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(pay));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(prot));
    if (x5chain.size() == 1) {
        map_add(inner_map.get(), cbor_u(constants::kCtxKeyX5Chain), cbor_bstr(x5chain.front()));
    } else if (!x5chain.empty()) {
        auto chain_array = cbor_arr(x5chain.size());
        for (const auto& der : x5chain) {
            arr_push(chain_array.get(), cbor_bstr(der));
        }
        map_add(inner_map.get(), cbor_u(constants::kCtxKeyX5Chain), std::move(chain_array));
    }
    return serialize(cbor_tag(constants::kPoeCtxTag, std::move(inner_map)));
}

// Build a ctx envelope whose key 5 carries the "x5chain-deferred" tstr marker.
inline std::vector<uint8_t> build_ctx_x5chain_deferred(const std::vector<uint8_t>& prot,
                                                       const std::vector<uint8_t>& pay) {
    using namespace cbor_helpers;
    auto inner_map = cbor_map(5);
    map_add(inner_map.get(), cbor_u(constants::kCtxKeySyntaxVersion), cbor_u(constants::kCtxSyntaxVersion));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyToolVersion),   cbor_tstr(constants::kToolVersion));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyPayload),       cbor_bstr(pay));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyProtected),     cbor_bstr(prot));
    map_add(inner_map.get(), cbor_u(constants::kCtxKeyX5Chain),
            cbor_tstr(constants::kX5ChainDeferredMarker));
    return serialize(cbor_tag(constants::kPoeCtxTag, std::move(inner_map)));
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

// Unwrap the outer #6.18 COSE_Sign1 tag. The writer always emits tagged
// output, so tests assert on that invariant rather than tolerating bare
// COSE_Sign1 arrays.
inline cbor_item_t* unwrap_cose_sign1(cbor_item_t* loaded) {
    if (!cbor_isa_tag(loaded) || cbor_tag_value(loaded) != constants::kCoseSign1Tag) {
        ADD_FAILURE() << "expected COSE_Sign1 tagged with #6." << constants::kCoseSign1Tag;
        return loaded;
    }
    return cbor_helpers::tag_item_view(loaded);
}

// Number of x5chain certs embedded in a serialised COSE_Sign1 blob.
inline std::size_t x5chain_count(const std::vector<uint8_t>& sign1_bytes) {
    cbor_load_result lr{};
    CborLoaded s1(cbor_load(sign1_bytes.data(), sign1_bytes.size(), &lr));
    cbor_item_t* sign1  = unwrap_cose_sign1(s1.get());
    cbor_item_t* unprot = cbor_array_handle(sign1)[1];
    cbor_pair* pairs = cbor_map_handle(unprot);
    for (std::size_t i = 0, n = cbor_map_size(unprot); i < n; ++i) {
        if (cbor_isa_uint(pairs[i].key) && cbor_get_int(pairs[i].key) == 33) {
            if (cbor_isa_bytestring(pairs[i].value)) {
                return 1;
            }
            if (!cbor_isa_array(pairs[i].value)) {
                ADD_FAILURE() << "x5chain is neither a bstr nor an array";
                return 0;
            }
            return cbor_array_size(pairs[i].value);
        }
    }
    return 0;
}

}  // namespace intel::dcap::poe::gen::test_helpers
