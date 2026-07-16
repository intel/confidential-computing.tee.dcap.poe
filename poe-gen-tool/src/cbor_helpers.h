/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cbor.h>

#include <array>
#include <cstdint>
#include <ctime>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::gen::cbor_helpers {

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

// ─── Read-side navigation / accessors ─────────────────────────────────────────
//
// These parse an already-decoded libcbor item tree. Each throws
// std::runtime_error (with `what` naming the offending element) when the item
// is missing or has an unexpected type, so callers can decode defensively
// without repeating the type checks. Returned raw cbor_item_t* are non-owning
// pointers into the tree owned by the CborItem returned from load().

// Parse a complete CBOR item from bytes. Throws when the bytes are not valid
// CBOR; `what` names the object for the error message.
[[nodiscard]] CborItem load(const std::vector<uint8_t>& bytes, std::string_view what);

// Integer-keyed map lookup: a non-negative key matches a CBOR uint, a negative
// key matches a negint. Returns nullptr when absent.
cbor_item_t* map_get(cbor_item_t* map, int64_t key);

// Text-keyed (definite string) map lookup. Returns nullptr when absent.
cbor_item_t* map_get_text(cbor_item_t* map, std::string_view label);

// Type assertions returning the same item on success.
cbor_item_t* as_map(cbor_item_t* it, std::string_view what);
cbor_item_t* as_array(cbor_item_t* it, std::string_view what);

// Bounds-checked array element access.
cbor_item_t* arr_at(cbor_item_t* arr, size_t idx, std::string_view what);

// Definite text / byte string extraction (copies out).
std::string as_tstr(cbor_item_t* it, std::string_view what);
std::vector<uint8_t> as_bstr(cbor_item_t* it, std::string_view what);

// cbor_tag_item() returns an *incremented* reference (libcbor #109 fix), not a
// borrow. Release that extra reference and return a borrowed view of the tagged
// item -- the enclosing tag keeps it alive. Prefer this over a bare
// cbor_tag_item() call, which silently leaks the returned reference.
cbor_item_t* tag_item_view(cbor_item_t* tag);

// Assert `it` is CBOR tag #6.<tag> and return its tagged (inner) item.
cbor_item_t* unwrap_tag(cbor_item_t* it, uint64_t tag, std::string_view what);

// Tag-1 epoch time: #6.1(uint) -> std::time_t.
[[nodiscard]] std::time_t as_epoch_time(cbor_item_t* it, std::string_view what);

// COSE algorithm label (a possibly-negative integer) -> int64_t.
[[nodiscard]] int64_t read_alg(cbor_item_t* it);

}  // namespace intel::dcap::poe::gen::cbor_helpers
