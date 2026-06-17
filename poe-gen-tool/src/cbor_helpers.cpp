/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor_helpers.h"

#include <openssl/evp.h>

#include <algorithm>
#include <cstdlib>
#include <stdexcept>
#include <string>

namespace intel::tools::poe::cbor_helpers {

void CFreeDeleter::operator()(unsigned char* p) const noexcept {
    std::free(p);
}

CborItem make_item(cbor_item_t* p, const char* what) {
    if (!p) throw std::runtime_error(std::string("libcbor allocation failed: ") + what);
    return CborItem(p);
}

CborItem cbor_u(uint64_t v) {
    if (v <= 0xFFu)        return make_item(cbor_build_uint8(static_cast<uint8_t>(v)),   "uint8");
    if (v <= 0xFFFFu)      return make_item(cbor_build_uint16(static_cast<uint16_t>(v)), "uint16");
    if (v <= 0xFFFFFFFFu)  return make_item(cbor_build_uint32(static_cast<uint32_t>(v)), "uint32");
    return                        make_item(cbor_build_uint64(v),                        "uint64");
}

CborItem cbor_tstr(std::string_view s) {
    return make_item(cbor_build_stringn(s.data(), s.size()), "text-string");
}

CborItem cbor_map(size_t n) { return make_item(cbor_new_definite_map(n),   "definite-map");   }
CborItem cbor_arr(size_t n) { return make_item(cbor_new_definite_array(n), "definite-array"); }
CborItem cbor_tag(uint64_t tag, CborItem inner) {
    // cbor_build_tag increments the inner item's refcount, so the inner
    // CborItem retains its own reference and decref's normally on destruction.
    return make_item(cbor_build_tag(tag, inner.get()), "tag");
}

// libcbor's `cbor_build_bytestring` takes `unsigned char*` (non-const) but
// copies the bytes internally, so casting away const is safe — the data is
// never written through. Centralizing the cast here keeps every other call
// site `const`-clean.
CborItem cbor_bstr_copy(const uint8_t* data, size_t size) {
    auto* p = const_cast<unsigned char*>(static_cast<const unsigned char*>(data));
    return make_item(cbor_build_bytestring(p, size), "byte-string");
}

CborItem cbor_bstr(const std::vector<uint8_t>& data) {
    return cbor_bstr_copy(data.data(), data.size());
}

CborItem cbor_encode_negint8(uint8_t val) {
    return make_item(cbor_build_negint8(val), "negint8");
}
CborItem cbor_encode_negint16(uint16_t val) {
    return make_item(cbor_build_negint16(val), "negint16");
}

void map_add(cbor_item_t* map, CborItem key, CborItem val) {
    cbor_pair pair;
    pair.key   = key.get();
    pair.value = val.get();
    if (!cbor_map_add(map, pair)) {
        throw std::runtime_error("cbor_map_add failed (out of memory or definite map full)");
    }
}

void arr_push(cbor_item_t* arr, CborItem item) {
    if (!cbor_array_push(arr, item.get())) {
        throw std::runtime_error("cbor_array_push failed (array is at capacity)");
    }
}

std::vector<uint8_t> serialize(CborItem item) {
    unsigned char* raw_buf = nullptr;
    size_t buf_size        = 0;
    const size_t written   = cbor_serialize_alloc(item.get(), &raw_buf, &buf_size);
    std::unique_ptr<unsigned char, CFreeDeleter> buf(raw_buf);
    // libcbor signals allocation failure by returning written=0 AND a null
    // buffer pointer. A non-null buffer with written=0 would indicate a
    // degenerate item tree (should not happen for definite-length items).
    if (!buf) {
        throw std::runtime_error("CBOR serialization failed (out of memory)");
    }
    if (written == 0) {
        throw std::runtime_error("CBOR serialization produced empty output");
    }
    return std::vector<uint8_t>(buf.get(), buf.get() + written);
}

std::array<uint8_t, 16> sha384_truncated_uuidv8(const cbor_item_t* item) {
    if (!item) {
        throw std::invalid_argument("cbor_helpers::sha384_truncated_uuidv8: null item");
    }

    // libcbor's cbor_serialize_alloc takes a non-const cbor_item_t* but does
    // not mutate it; const-cast is safe.
    unsigned char* raw_buf = nullptr;
    size_t buf_size = 0;
    const size_t written = cbor_serialize_alloc(
        const_cast<cbor_item_t*>(item), &raw_buf, &buf_size);
    std::unique_ptr<unsigned char, CFreeDeleter> buf(raw_buf);
    if (!buf || written == 0) {
        throw std::runtime_error("cbor_helpers::sha384_truncated_uuidv8: serialize failed");
    }

    std::array<uint8_t, 48> digest{};
    size_t digest_len = digest.size();
    if (EVP_Q_digest(nullptr, "SHA384", nullptr, buf.get(), written,
                     digest.data(), &digest_len) != 1
        || digest_len != digest.size()) {
        throw std::runtime_error("cbor_helpers::sha384_truncated_uuidv8: SHA-384 failed");
    }

    std::array<uint8_t, 16> uuid{};
    std::copy_n(digest.begin(), uuid.size(), uuid.begin());
    uuid[6] = (uuid[6] & 0x0F) | 0x80;  // RFC 9562 §5.8 version 8
    uuid[8] = (uuid[8] & 0x3F) | 0x80;  // RFC 9562 §4.1 variant 10xx
    return uuid;
}

}  // namespace intel::tools::poe::cbor_helpers
