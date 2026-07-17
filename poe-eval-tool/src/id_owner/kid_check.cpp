/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/kid_check.h"

#include "openssl_utils.h"
#include "poe_corim_parser.h"

#include <openssl/x509.h>
#include <openssl/evp.h>
#include <openssl/bn.h>
#include <cbor.h>

#include <algorithm>
#include <cstdlib>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::eval {

namespace {

struct CborDeleter {
    void operator()(cbor_item_t* p) const noexcept {
        if (p) cbor_decref(&p);
    }
};
using CborItem = std::unique_ptr<cbor_item_t, CborDeleter>;

CborItem make_item(cbor_item_t* p, const char* what) {
    if (!p) throw std::runtime_error(std::string("libcbor allocation failed: ") + what);
    return CborItem(p);
}

CborItem make_int8(int8_t value) {
    if (value < 0) {
        return make_item(cbor_build_negint8(static_cast<uint8_t>(-value - 1)), "negint8");
    }
    return make_item(cbor_build_uint8(static_cast<uint8_t>(value)), "uint8");
}

CborItem make_bytestring(const std::vector<uint8_t>& data) {
    return make_item(cbor_build_bytestring(data.data(), data.size()), "byte-string");
}

CborItem make_definite_map(size_t n) {
    return make_item(cbor_new_definite_map(n), "definite-map");
}

void map_add(cbor_item_t* map, CborItem key, CborItem val) {
    cbor_pair pair{};
    pair.key   = key.get();
    pair.value = val.get();
    if (!cbor_map_add(map, pair)) {
        throw std::runtime_error("libcbor map add failed");
    }
}

std::vector<uint8_t> compute_cose_key_thumbprint(EVP_PKEY* pkey) {
    BIGNUM* bn_x = nullptr;
    BIGNUM* bn_y = nullptr;
    if (EVP_PKEY_get_bn_param(pkey, "qx", &bn_x) != 1 || !bn_x || EVP_PKEY_get_bn_param(pkey, "qy", &bn_y) != 1 ||
        !bn_y) {
        if (bn_x) BN_free(bn_x);
        if (bn_y) BN_free(bn_y);
        throw std::runtime_error("failed to extract EC P-384 coordinates");
    }

    std::vector<uint8_t> x_bytes(48, 0);
    std::vector<uint8_t> y_bytes(48, 0);
    if (BN_bn2binpad(bn_x, x_bytes.data(), 48) != 48 || BN_bn2binpad(bn_y, y_bytes.data(), 48) != 48) {
        BN_free(bn_x);
        BN_free(bn_y);
        throw std::runtime_error("failed to serialize EC coordinates");
    }
    BN_free(bn_x);
    BN_free(bn_y);

    // Deterministic CBOR key order (1, -1, -2, -3) to match the canonical
    // COSE map-key ordering; libcbor serializes map entries in insertion order,
    // so this order directly determines the hashed bytes.
    CborItem map = make_definite_map(4);

    // label 1: EC2
    CborItem key_kty = make_int8(1);
    CborItem val_kty = make_int8(2);
    map_add(map.get(), std::move(key_kty), std::move(val_kty));

    // label -1: curve P-384
    CborItem key_crv = make_int8(-1);
    CborItem val_crv = make_int8(2);
    map_add(map.get(), std::move(key_crv), std::move(val_crv));

    // label -2
    CborItem key_x = make_int8(-2);
    CborItem val_x = make_bytestring(x_bytes);
    map_add(map.get(), std::move(key_x), std::move(val_x));

    // label -3
    CborItem key_y = make_int8(-3);
    CborItem val_y = make_bytestring(y_bytes);
    map_add(map.get(), std::move(key_y), std::move(val_y));

    unsigned char* raw_buf = nullptr;
    size_t buf_size        = 0;
    const size_t written   = cbor_serialize_alloc(map.get(), &raw_buf, &buf_size);
    if (!raw_buf || written == 0) {
        std::free(raw_buf);
        throw std::runtime_error("CBOR serialization failed");
    }
    std::vector<uint8_t> cbor_bytes(raw_buf, raw_buf + written);
    std::free(raw_buf);

    std::vector<uint8_t> digest(48);
    size_t out_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr, cbor_bytes.data(), cbor_bytes.size(), digest.data(), &out_len) != 1 ||
        out_len != 48) {
        throw std::runtime_error("SHA-384 digest of COSE Key failed");
    }
    return digest;
}

}  // namespace

KidCheckResult perform_kid_check(const std::vector<std::byte>& poe_bytes) {
    eval_lib::CorimParser cp;
    eval_lib::CorimData cd;
    if (cp.parse(std::span<const std::byte>(poe_bytes.data(), poe_bytes.size()), cd) != PoeStatus::OK) {
        throw std::runtime_error("failed to parse CoRIM for kid check");
    }
    if (cd.x5chain.empty()) {
        throw std::runtime_error("x5chain is empty in CoRIM for kid check");
    }

    const auto& leaf_bytes = cd.x5chain.front();
    const unsigned char* p = reinterpret_cast<const unsigned char*>(leaf_bytes.data());
    shared::X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(leaf_bytes.size())));
    if (!cert) {
        throw std::runtime_error("failed to parse leaf certificate DER for kid check");
    }

    shared::EVPKeyPtr pkey(X509_get_pubkey(cert.get()));
    if (!pkey) {
        throw std::runtime_error("failed to extract public key from leaf certificate for kid check");
    }

    std::vector<uint8_t> thumbprint = compute_cose_key_thumbprint(pkey.get());

    std::vector<uint8_t> kid_bytes(cd.kid.size());
    std::transform(cd.kid.begin(), cd.kid.end(), kid_bytes.begin(),
                   [](std::byte b) { return static_cast<uint8_t>(b); });

    KidCheckResult result;
    result.matched    = (kid_bytes == thumbprint);
    result.kid        = std::move(kid_bytes);
    result.thumbprint = std::move(thumbprint);

    return result;
}

}  // namespace intel::dcap::poe::eval
