/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor/generic_cbor_parser.h"
#include "cbor/cbor_exceptions.h"
#include "cbor/cbor_types.h"
#include <cbor.h>
#include <limits>

namespace intel::dcap::poe::eval_lib::cbor {

// CborTag implementation
CborTag::CborTag(uint64_t t, CborValue&& v) : tag(t), value(std::make_unique<CborValue>(std::move(v))) {}

CborTag::CborTag(CborTagId t, CborValue&& v)
    : tag(static_cast<uint64_t>(t)), value(std::make_unique<CborValue>(std::move(v))) {}

CborTag::CborTag(const CborTag& other)
    : tag(other.tag), value(other.value ? std::make_unique<CborValue>(*other.value) : nullptr) {}

CborTag& CborTag::operator=(const CborTag& other) {
    if (this != &other) {
        tag   = other.tag;
        value = other.value ? std::make_unique<CborValue>(*other.value) : nullptr;
    }
    return *this;
}

const CborValue& CborTag::as_ref() const {
    if (!value) {
        throw ParseException("CborTag Value has no value");
    }
    return *value;
}

// CborValue accessors
int64_t CborValue::as_int() const {
    if (!is_int()) {
        throw ParseException("CborValue is not an integer");
    }
    return std::get<int64_t>(value_);
}

int32_t CborValue::as_int32() const {
    if (!is_int()) {
        throw ParseException("CborValue is not an integer");
    }
    const auto v = std::get<int64_t>(value_);
    if (v < std::numeric_limits<int32_t>::min() || v > std::numeric_limits<int32_t>::max()) {
        throw ParseException("CborValue integer out of int32_t range: " + std::to_string(v));
    }
    return static_cast<int32_t>(v);
}

uint64_t CborValue::as_uint() const {
    if (!is_uint()) {
        throw ParseException("CborValue is not an unsigned integer");
    }
    return std::get<uint64_t>(value_);
}

uint32_t CborValue::as_uint32() const {
    if (!is_uint()) {
        throw ParseException("CborValue is not an unsigned integer");
    }
    const auto v = std::get<uint64_t>(value_);
    if (v > static_cast<uint64_t>(std::numeric_limits<uint32_t>::max())) {
        throw ParseException("CborValue unsigned integer out of uint32_t range: " + std::to_string(v));
    }
    return static_cast<uint32_t>(v);
}

double CborValue::as_double() const {
    if (!is_double()) {
        throw ParseException("CborValue is not a double");
    }
    return std::get<double>(value_);
}

bool CborValue::as_bool() const {
    if (!is_bool()) {
        throw ParseException("CborValue is not a boolean");
    }
    return std::get<bool>(value_);
}

const std::string& CborValue::as_string() const {
    if (!is_string()) {
        throw ParseException("CborValue is not a string");
    }
    return std::get<std::string>(value_);
}

const CborBytes& CborValue::as_bytes() const {
    if (!is_bytes()) {
        throw ParseException("CborValue is not a byte string");
    }
    return std::get<CborBytes>(value_);
}

const CborArray& CborValue::as_array() const {
    if (!is_array()) {
        throw ParseException("CborValue is not an array");
    }
    return std::get<CborArray>(value_);
}

const CborObject& CborValue::as_object() const {
    if (!is_object()) {
        throw ParseException("CborValue is not an object");
    }
    return std::get<CborObject>(value_);
}

const CborTag& CborValue::as_tag() const {
    if (!is_tag()) {
        throw ParseException("CborValue is not a tagged value");
    }
    return std::get<CborTag>(value_);
}

const CborValue& CborValue::as_tag(CborTagId cbor_tag) const {
    if (!is_tag()) {
        throw ParseException("CborValue is not a tagged value");
    }
    if (std::get<CborTag>(value_).tag != static_cast<uint64_t>(cbor_tag)) {
        throw ParseException("CborValue tag does not match the expected tag");
    }
    return std::get<CborTag>(value_).as_ref();
}

std::optional<CborValue> CborValue::get_key(int64_t key) const {
    if (!is_object()) {
        return std::nullopt;
    }

    const auto& obj = as_object();
    auto it         = obj.find(key);
    if (it != obj.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<CborValue> CborValue::get_key(const std::string& key) const {
    if (!is_object()) {
        return std::nullopt;
    }

    const auto& obj = as_object();
    auto it         = obj.find(key);
    if (it != obj.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::optional<CborValue> CborValue::get_index(size_t index) const {
    if (!is_array()) {
        return std::nullopt;
    }

    const auto& arr = as_array();
    if (index >= arr.size()) {
        return std::nullopt;
    }
    return arr[index];
}

std::optional<CborValue> CborValue::get(int64_t k) const {
    if (is_array()) {
        return get_index(static_cast<size_t>(k));
    }

    if (is_object()) {
        return get_key(k);
    }
    return std::nullopt;
}

std::optional<CborValue> CborValue::get_value_by_path(const std::vector<CborField>& path) const {
    std::optional<CborValue> iter = *this;
    for (const auto& segment : path) {
        if (!iter.has_value()) {
            return std::nullopt;
        }

        if (std::holds_alternative<int64_t>(segment.value)) {
            int64_t idx = std::get<int64_t>(segment.value);
            if (iter->is_array()) {
                if (idx < 0) {
                    return std::nullopt;
                }
                iter = iter->get(static_cast<size_t>(idx));
            } else {
                iter = iter->get(idx);
            }
        } else {
            const std::string& key = std::get<std::string>(segment.value);
            iter                   = iter->get(key);
        }
    }
    return iter;
}

size_t CborValue::size() const {
    if (is_array()) {
        return as_array().size();
    } else if (is_object()) {
        return as_object().size();
    }
    return 0;
}

const CborValue& CborValue::operator[](int64_t index) const {
    if (is_array()) {
        const auto& arr = as_array();
        if (index < 0 || index >= static_cast<int64_t>(arr.size())) {
            throw ParseException("Array index out of bounds");
        }
        return arr.at(static_cast<size_t>(index));
    }
    if (is_object()) {
        const auto& obj = as_object();
        auto it         = obj.find(static_cast<int64_t>(index));
        if (it != obj.end()) {
            return it->second;
        }
    }
    throw ParseException("CborValue is neither an array nor a map containing key: " + std::to_string(index));
}

CborValue::Iterator CborValue::begin() const {
    if (!is_array()) {
        throw ParseException("CborValue::begin() called on non-array type");
    }
    return Iterator(this, 0);
}

CborValue::Iterator CborValue::end() const {
    if (!is_array()) {
        throw ParseException("CborValue::end() called on non-array type");
    }
    return Iterator(this, size());
}

// GenericCborParser implementation
CborValue GenericCborParser::parse(std::span<const uint8_t> data) {
    cbor_load_result result = {};
    cbor_item_uptr cbor_item(cbor_load(data.data(), data.size(), &result));

    if (result.error.code != CBOR_ERR_NONE) {
        throw ParseException("Provided CBOR is not valid. Error code: " + std::to_string(result.error.code) +
                             " near position: " + std::to_string(result.error.position));
    }

    size_t depth = 0;
    return parse_value(cbor_item.get(), depth);
}

CborValue GenericCborParser::parse(const cbor_item_t& item) {
    size_t depth = 0;
    return parse_value(&item, depth);
}

CborValue GenericCborParser::parse_value(const cbor_item_t* item, size_t& depth) {
    if (!item) {
        return CborValue(std::monostate{});
    }

    // Use >= so depth==max_depth_ is already the last permitted level.
    if (depth >= max_depth_) {
        throw ParseException("CBOR nesting depth exceeds maximum allowed depth of " + std::to_string(max_depth_));
    }

    cbor_type type = cbor_typeof(item);

    switch (type) {
        case CBOR_TYPE_UINT: {
            uint64_t value = 0;
            auto width     = cbor_int_get_width(item);
            switch (width) {
                case CBOR_INT_8:
                    value = cbor_get_uint8(item);
                    break;
                case CBOR_INT_16:
                    value = cbor_get_uint16(item);
                    break;
                case CBOR_INT_32:
                    value = cbor_get_uint32(item);
                    break;
                case CBOR_INT_64:
                    value = cbor_get_uint64(item);
                    break;
            }
            return CborValue(value);
        }

        case CBOR_TYPE_NEGINT: {
            uint64_t raw = 0;
            auto width   = cbor_int_get_width(item);
            switch (width) {
                case CBOR_INT_8:
                    raw = cbor_get_uint8(item);
                    break;
                case CBOR_INT_16:
                    raw = cbor_get_uint16(item);
                    break;
                case CBOR_INT_32:
                    raw = cbor_get_uint32(item);
                    break;
                case CBOR_INT_64:
                    raw = cbor_get_uint64(item);
                    break;
            }
            // SEC-3: guard against UB — CBOR encodes n as (raw) meaning value = -1 - raw.
            // The minimum int64_t is -2^63 = -1 - (2^63 - 1), so raw <= INT64_MAX is safe.
            if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                throw ParseException("CBOR negative integer out of representable int64_t range");
            }
            // CBOR negative integers are encoded as -1 - n
            const int64_t value = -static_cast<int64_t>(raw) - 1;
            return CborValue(value);
        }

        case CBOR_TYPE_BYTESTRING: {
            CborBytes bytes(cbor_bytestring_handle(item), cbor_bytestring_handle(item) + cbor_bytestring_length(item));
            return CborValue(std::move(bytes));
        }

        case CBOR_TYPE_STRING: {
            std::string str(reinterpret_cast<const char*>(cbor_string_handle(item)), cbor_string_length(item));
            return CborValue(std::move(str));
        }

        case CBOR_TYPE_ARRAY: {
            depth++;
            auto result = CborValue(parse_array(item, depth));
            depth--;
            return result;
        }

        case CBOR_TYPE_MAP: {
            depth++;
            auto result = CborValue(parse_map(item, depth));
            depth--;
            return result;
        }

        case CBOR_TYPE_TAG: {
            depth++;
            auto result = CborValue(parse_tag(item, depth));
            depth--;
            return result;
        }

        case CBOR_TYPE_FLOAT_CTRL: {
            if (cbor_float_ctrl_is_ctrl(item)) {
                // Handle special control values
                switch (cbor_ctrl_value(item)) {
                    case CBOR_CTRL_FALSE:
                        return CborValue(false);
                    case CBOR_CTRL_TRUE:
                        return CborValue(true);
                    case CBOR_CTRL_NULL:
                    case CBOR_CTRL_UNDEF:
                        return CborValue(std::monostate{});
                    default:
                        throw ParseException("Unsupported control value: " + std::to_string(cbor_ctrl_value(item)));
                }
            } else {
                // Handle floating point
                if (cbor_is_float(item)) {
                    return CborValue(static_cast<double>(cbor_float_get_float(item)));
                } else {
                    return CborValue(cbor_float_get_float8(item));
                }
            }
        }

        default:
            throw ParseException("Unsupported CBOR type: " + std::to_string(type));
    }
}

CborArray GenericCborParser::parse_array(const cbor_item_t* item, size_t& depth) {
    if (!cbor_isa_array(item)) {
        throw ParseException("Item is not a CBOR array");
    }

    CborArray result;
    size_t array_size = cbor_array_size(item);
    result.reserve(array_size);

    for (size_t i = 0; i < array_size; ++i) {
        cbor_item_t* elem = cbor_array_get(item, i);
        result.push_back(parse_value(elem, depth));
        cbor_decref(&elem);
    }

    return result;
}

CborObject GenericCborParser::parse_map(const cbor_item_t* item, size_t& depth) {
    if (!cbor_isa_map(item)) {
        throw ParseException("Item is not a CBOR map");
    }

    CborObject result;
    size_t map_size = cbor_map_size(item);

    for (size_t i = 0; i < map_size; ++i) {
        auto pair          = cbor_map_handle(item)[i];
        cbor_type key_type = cbor_typeof(pair.key);

        CborField key;
        if (key_type == CBOR_TYPE_STRING) {
            key =
                std::string(reinterpret_cast<const char*>(cbor_string_handle(pair.key)), cbor_string_length(pair.key));
        } else if (key_type == CBOR_TYPE_UINT || key_type == CBOR_TYPE_NEGINT) {
            int64_t int_key = 0;
            auto width      = cbor_int_get_width(pair.key);
            switch (width) {
                case CBOR_INT_8:
                    int_key = cbor_get_uint8(pair.key);
                    break;
                case CBOR_INT_16:
                    int_key = cbor_get_uint16(pair.key);
                    break;
                case CBOR_INT_32:
                    int_key = cbor_get_uint32(pair.key);
                    break;
                case CBOR_INT_64: {
                    uint64_t raw = cbor_get_uint64(pair.key);
                    if (raw > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                        if (key_type == CBOR_TYPE_NEGINT)
                            throw ParseException("CBOR negative map key out of int64_t range");
                        throw ParseException("CBOR unsigned map key out of int64_t range");
                    }
                    int_key = static_cast<int64_t>(raw);
                    break;
                }
            }
            if (key_type == CBOR_TYPE_NEGINT) {
                int_key = -int_key - 1;
            }
            key = int_key;
        } else {
            throw ParseException("Unsupported map key type in CBOR map");
        }

        result[key] = parse_value(pair.value, depth);
    }

    return result;
}

CborTag GenericCborParser::parse_tag(const cbor_item_t* item, size_t& depth) {
    if (!cbor_isa_tag(item)) {
        throw ParseException("Item is not a CBOR tag");
    }

    uint64_t tag             = cbor_tag_value(item);
    cbor_item_t* tagged_item = cbor_tag_item(item);
    CborValue value          = parse_value(tagged_item, depth);

    return CborTag(tag, std::move(value));
}

}  // namespace intel::dcap::poe::eval_lib::cbor
