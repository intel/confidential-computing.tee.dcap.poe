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

namespace intel::dcap::poe::gen::cbor_helpers {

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
    cbor_pair pair{};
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

// ─── Read-side navigation / accessors ─────────────────────────────────────────

CborItem load(const std::vector<uint8_t>& bytes, std::string_view what) {
    cbor_load_result lr{};
    CborItem item(cbor_load(bytes.data(), bytes.size(), &lr));
    if (lr.error.code != CBOR_ERR_NONE || !item) {
        throw std::runtime_error(std::string(what) + " is not valid CBOR (libcbor error code " +
                                 std::to_string(lr.error.code) + ")");
    }
    return item;
}

cbor_item_t* map_get(cbor_item_t* map, int64_t key) {
    cbor_pair* pairs = cbor_map_handle(map);
    for (size_t i = 0, n = cbor_map_size(map); i < n; ++i) {
        cbor_item_t* k = pairs[i].key;
        const bool hit = key >= 0
            ? (cbor_isa_uint(k) && cbor_get_int(k) == static_cast<uint64_t>(key))
            : (cbor_isa_negint(k) && cbor_get_int(k) == static_cast<uint64_t>(-key - 1));
        if (hit) return pairs[i].value;
    }
    return nullptr;
}

cbor_item_t* map_get_text(cbor_item_t* map, std::string_view label) {
    cbor_pair* pairs = cbor_map_handle(map);
    for (size_t i = 0, n = cbor_map_size(map); i < n; ++i) {
        cbor_item_t* k = pairs[i].key;
        if (cbor_isa_string(k) && !cbor_string_is_indefinite(k)) {
            std::string_view kv(reinterpret_cast<const char*>(cbor_string_handle(k)),
                                cbor_string_length(k));
            if (kv == label) return pairs[i].value;
        }
    }
    return nullptr;
}

cbor_item_t* as_map(cbor_item_t* it, std::string_view what) {
    if (!it || !cbor_isa_map(it)) throw std::runtime_error(std::string(what) + " is not a CBOR map");
    return it;
}

cbor_item_t* as_array(cbor_item_t* it, std::string_view what) {
    if (!it || !cbor_isa_array(it)) throw std::runtime_error(std::string(what) + " is not a CBOR array");
    return it;
}

cbor_item_t* arr_at(cbor_item_t* arr, size_t idx, std::string_view what) {
    if (idx >= cbor_array_size(arr)) throw std::runtime_error(std::string(what) + ": array too short");
    return cbor_array_handle(arr)[idx];
}

std::string as_tstr(cbor_item_t* it, std::string_view what) {
    if (!it || !cbor_isa_string(it) || cbor_string_is_indefinite(it))
        throw std::runtime_error(std::string(what) + " is not a definite text string");
    return std::string(reinterpret_cast<const char*>(cbor_string_handle(it)), cbor_string_length(it));
}

std::vector<uint8_t> as_bstr(cbor_item_t* it, std::string_view what) {
    if (!it || !cbor_isa_bytestring(it) || cbor_bytestring_is_indefinite(it))
        throw std::runtime_error(std::string(what) + " is not a definite byte string");
    const auto* d = cbor_bytestring_handle(it);
    return std::vector<uint8_t>(d, d + cbor_bytestring_length(it));
}

cbor_item_t* tag_item_view(cbor_item_t* tag) {
    // cbor_tag_item() returns an incremented reference; release the extra ref
    // and return a borrowed view -- the parent tag keeps the inner item alive.
    cbor_item_t* inner = cbor_tag_item(tag);
    cbor_item_t* extra = inner;
    cbor_decref(&extra);
    return inner;
}

cbor_item_t* unwrap_tag(cbor_item_t* it, uint64_t tag, std::string_view what) {
    if (!it || !cbor_isa_tag(it) || cbor_tag_value(it) != tag)
        throw std::runtime_error(std::string(what) + ": expected CBOR tag #6." + std::to_string(tag));
    return tag_item_view(it);
}

std::time_t as_epoch_time(cbor_item_t* it, std::string_view what) {
    cbor_item_t* inner = unwrap_tag(it, 1, what);
    if (!cbor_isa_uint(inner)) throw std::runtime_error(std::string(what) + " epoch value is not a uint");
    return static_cast<std::time_t>(cbor_get_int(inner));
}

int64_t read_alg(cbor_item_t* it) {
    if (cbor_isa_uint(it)) return static_cast<int64_t>(cbor_get_int(it));
    if (cbor_isa_negint(it)) return -1 - static_cast<int64_t>(cbor_get_int(it));
    throw std::runtime_error("COSE alg label is not an integer");
}

}  // namespace intel::dcap::poe::gen::cbor_helpers
