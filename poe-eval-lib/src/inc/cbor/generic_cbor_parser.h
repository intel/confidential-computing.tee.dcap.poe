/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <vector>
#include <map>
#include <string>
#include <variant>
#include <memory>
#include <optional>
#include <span>
#include <type_traits>

struct cbor_item_t;

namespace intel::dcap::poe::eval_lib::cbor {

enum class CborTagId {
    kCoseSign1       = 18,
    kUri             = 32,
    kUuid            = 37,
    kCwt             = 61,
    kOid             = 111,
    kCorim           = 501,
    kComid           = 506,
    kDigest          = 557,
    kSvn             = 552,
    kConciseEvidence = 571,
    kComparison      = 60010
};

/**
 * Forward declaration for recursive type definition
 */
class CborValue;

/**
 * Represents a single segment in a nested CBOR path or map key (either integer index/key or string key)
 */
struct CborField {
    std::variant<int64_t, std::string> value;

    CborField() : value(int64_t(0)) {}
    CborField(int64_t v) : value(v) {}
    CborField(int v) : value(static_cast<int64_t>(v)) {}
    CborField(const std::string& v) : value(v) {}
    CborField(const char* v) : value(std::string(v)) {}

    bool operator<(const CborField& other) const { return value < other.value; }

    bool operator==(const CborField& other) const { return value == other.value; }
};

/**
 * Type aliases for CBOR data structures
 */
using CborObject = std::map<CborField, CborValue>;
using CborArray  = std::vector<CborValue>;
using CborBytes  = std::vector<uint8_t>;

/**
 * Tagged CBOR value structure
 */
struct CborTag {
    uint64_t tag;
    std::unique_ptr<CborValue> value;
    CborTag(uint64_t t, CborValue&& v);
    CborTag(CborTagId t, CborValue&& v);
    CborTag(const CborTag& other);
    CborTag(CborTag&& other) noexcept = default;
    CborTag& operator=(const CborTag& other);
    CborTag& operator=(CborTag&& other) noexcept = default;

    const CborValue& as_ref() const;
};

/**
 * Variant type that can hold any CBOR value
 */
class CborValue {
public:
    using ValueType = std::variant<std::monostate,  // undefined/null
                                   int64_t,         // integer (positive or negative)
                                   uint64_t,        // unsigned integer
                                   double,          // floating point
                                   bool,            // boolean
                                   std::string,     // text string
                                   CborBytes,       // byte string
                                   CborArray,       // array
                                   CborObject,      // map with mixed/integer/string keys
                                   CborTag          // tagged value
                                   >;

    CborValue() : value_(std::monostate{}) {}
    CborValue(const CborValue&)            = default;
    CborValue(CborValue&&)                 = default;
    CborValue& operator=(const CborValue&) = default;
    CborValue& operator=(CborValue&&)      = default;

    // Explicit constructors for container types to avoid ambiguity
    CborValue(const CborArray& arr) : value_(arr) {}
    CborValue(CborArray&& arr) : value_(std::move(arr)) {}
    CborValue(const CborObject& obj) : value_(obj) {}
    CborValue(CborObject&& obj) : value_(std::move(obj)) {}
    CborValue(const CborTag& tag) : value_(tag) {}
    CborValue(CborTag&& tag) : value_(std::move(tag)) {}
    CborValue(const char* str) : value_(std::string(str ? str : "")) {}
    template <size_t N>
    CborValue(const char (&str)[N]) : value_(std::string(str)) {}

    template <typename T>
        requires(!std::is_same_v<std::decay_t<T>, CborValue> && !std::is_same_v<std::decay_t<T>, CborArray> &&
                 !std::is_same_v<std::decay_t<T>, CborObject> && !std::is_same_v<std::decay_t<T>, CborTag> &&
                 (std::is_constructible_v<ValueType, T> || std::is_convertible_v<T, ValueType>))
    CborValue(T&& val) : value_(std::forward<T>(val)) {}

    // Type checking
    [[nodiscard]] bool is_undefined() const { return std::holds_alternative<std::monostate>(value_); }
    [[nodiscard]] bool is_int() const { return std::holds_alternative<int64_t>(value_); }
    [[nodiscard]] bool is_uint() const { return std::holds_alternative<uint64_t>(value_); }
    [[nodiscard]] bool is_double() const { return std::holds_alternative<double>(value_); }
    [[nodiscard]] bool is_bool() const { return std::holds_alternative<bool>(value_); }
    [[nodiscard]] bool is_string() const { return std::holds_alternative<std::string>(value_); }
    [[nodiscard]] bool is_bytes() const { return std::holds_alternative<CborBytes>(value_); }
    [[nodiscard]] bool is_array() const { return std::holds_alternative<CborArray>(value_); }
    [[nodiscard]] bool is_object() const { return std::holds_alternative<CborObject>(value_); }
    [[nodiscard]] bool is_tag() const { return std::holds_alternative<CborTag>(value_); }

    // Value accessors with type checking
    int64_t as_int() const;
    int32_t as_int32() const;
    uint64_t as_uint() const;
    uint32_t as_uint32() const;
    double as_double() const;
    bool as_bool() const;
    const std::string& as_string() const;
    const CborBytes& as_bytes() const;
    const CborArray& as_array() const;
    const CborObject& as_object() const;
    const CborTag& as_tag() const;
    const CborValue& as_tag(CborTagId cbor_tag) const;

    // Convenience accessors for maps and arrays
    std::optional<CborValue> get_key(int64_t key) const;
    std::optional<CborValue> get_key(const std::string& key) const;
    std::optional<CborValue> get_index(size_t index) const;

    std::optional<CborValue> get(int64_t k) const;
    std::optional<CborValue> get(int k) const { return get(static_cast<int64_t>(k)); }
    std::optional<CborValue> get(size_t k) const { return get(static_cast<int64_t>(k)); }
    std::optional<CborValue> get(const std::string& key) const { return get_key(key); }

    // Path traversal
    std::optional<CborValue> get_value_by_path(const std::vector<CborField>& path) const;

    // Direct access operators (throw on invalid access)
    const CborValue& operator[](int64_t index) const;

    // Size for arrays and maps
    size_t size() const;

    // Direct access to variant
    const ValueType& value() const { return value_; }
    ValueType& value() { return value_; }

    // Iterator support for range-based for loops
    class Iterator {
    public:
        Iterator(const CborValue* cbor_value, size_t index) : cbor_value_(cbor_value), index_(index) {}

        const CborValue& operator*() const { return (*cbor_value_)[static_cast<int64_t>(index_)]; }
        const CborValue* operator->() const { return &(*cbor_value_)[static_cast<int64_t>(index_)]; }

        Iterator& operator++() {
            ++index_;
            return *this;
        }
        Iterator operator++(int) {
            Iterator tmp = *this;
            ++index_;
            return tmp;
        }

        bool operator==(const Iterator& other) const {
            return cbor_value_ == other.cbor_value_ && index_ == other.index_;
        }

    private:
        const CborValue* cbor_value_;
        size_t index_;
    };

    Iterator begin() const;
    Iterator end() const;

private:
    ValueType value_;
};

/**
 * Generic CBOR parser class
 * Parses CBOR data and returns a CborValue structure that can be traversed
 */
class GenericCborParser {
public:
    virtual ~GenericCborParser() = default;
    /**
     * Maximum nesting depth for CBOR structures
     * Can be adjusted based on security requirements
     */
    static constexpr size_t MAX_DEPTH = 16;

    /**
     * Constructor with optional custom max depth
     * @param max_depth Maximum nesting depth (defaults to MAX_DEPTH)
     */
    explicit GenericCborParser(size_t max_depth = MAX_DEPTH) : max_depth_(max_depth) {}

    /**
     * Parse CBOR data from a contiguous byte range (std::span, vector, array, ptr+size, …).
     * @param data View of the CBOR-encoded bytes
     * @return Parsed CBOR value
     */
    virtual CborValue parse(std::span<const uint8_t> data);

    /**
     * Parse CBOR from an existing cbor_item_t.
     * @param item Non-null reference to an already-loaded libcbor item
     * @return Parsed CBOR value
     */
    virtual CborValue parse(const cbor_item_t& item);

private:
    CborValue parse_value(const cbor_item_t* item, size_t& depth);
    CborArray parse_array(const cbor_item_t* item, size_t& depth);
    CborObject parse_map(const cbor_item_t* item, size_t& depth);
    CborTag parse_tag(const cbor_item_t* item, size_t& depth);

    size_t max_depth_;
};

}  // namespace intel::dcap::poe::eval_lib::cbor
