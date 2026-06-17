/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cbor.h>

#include <array>
#include <cstdint>
#include <memory>
#include <string_view>
#include <vector>

namespace intel::tools::poe::cbor_helpers {

// ─── RAII wrappers ────────────────────────────────────────────────────────────

struct CborDeleter {
    void operator()(cbor_item_t* p) const noexcept {
        if (p) cbor_decref(&p);
    }
};
using CborItem = std::unique_ptr<cbor_item_t, CborDeleter>;

// RAII deleter for libcbor's malloc'd serialization buffer.
struct CFreeDeleter {
    void operator()(unsigned char* p) const noexcept;
};

// Wrap a freshly-built libcbor item, throwing on allocation failure. libcbor
// returns NULL from cbor_build_* / cbor_new_* when malloc fails; passing that
// NULL on to cbor_map_add / cbor_array_push would dereference and crash.
CborItem make_item(cbor_item_t* p, const char* what);

// ─── Convenience builders ─────────────────────────────────────────────────────

// Pick the smallest libcbor uint encoding that fits.
CborItem cbor_u(uint64_t v);

CborItem cbor_tstr(std::string_view s);
CborItem cbor_map(size_t n);
CborItem cbor_arr(size_t n);
CborItem cbor_tag(uint64_t tag, CborItem inner);

// Build a CBOR byte-string copying the input bytes.
CborItem cbor_bstr_copy(const uint8_t* data, size_t size);
CborItem cbor_bstr(const std::vector<uint8_t>& data);
template <size_t N>
CborItem cbor_bstr(const std::array<uint8_t, N>& data) {
    return cbor_bstr_copy(data.data(), data.size());
}

// Encode a CBOR negative integer N = -(val + 1).
//   cbor_encode_negint8(34) → -35,  cbor_encode_negint8(100) → -101
CborItem cbor_encode_negint8(uint8_t val);
CborItem cbor_encode_negint16(uint16_t val);

// ─── Map/Array helpers ────────────────────────────────────────────────────────

// After cbor_map_add / cbor_array_push libcbor holds its own reference, so
// the CborItem wrappers still need to decref their reference on destruction.
void map_add(cbor_item_t* map, CborItem key, CborItem val);
void arr_push(cbor_item_t* arr, CborItem item);

// ─── Serialize ────────────────────────────────────────────────────────────────

// Serialize item to bytes. Exception-safe: cbor_serialize_alloc's malloc'd
// buffer is owned by a unique_ptr for the entire function so an OOM in the
// std::vector copy below cannot leak it.
std::vector<uint8_t> serialize(CborItem item);

// ─── Derived IDs ──────────────────────────────────────────────────────────────

// SHA-384 over serialized CBOR of `item`, truncated to 16B with UUIDv8
// version/variant bits set per RFC 9562. Throws on null/serialize/digest fail.
[[nodiscard]] std::array<uint8_t, 16>
sha384_truncated_uuidv8(const cbor_item_t* item);

}  // namespace intel::tools::poe::cbor_helpers
