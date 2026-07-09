/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once
#include <iomanip>
#include <string>
#include <utility>
#include <vector>
#include <optional>

#include "cbor/generic_cbor_parser.h"

namespace intel::dcap::poe::eval_lib::cbor {

struct OID {
    std::vector<uint8_t> data;

    friend std::ostream& operator<<(std::ostream& os, const OID& uuid);

    bool operator==(const OID& rhs) const;
};

enum class HashAlg { kNone = 0, kSha256 = 1, kSha384 = 7 };

[[nodiscard]] inline std::string to_string(HashAlg hash_alg) {
    switch (hash_alg) {
        case HashAlg::kNone:
            return "None";
        case HashAlg::kSha256:
            return "SHA-256";
        case HashAlg::kSha384:
            return "SHA-384";
        default:
            return "Unknown";
    }
}

struct Hash {
    HashAlg alg;
    std::vector<uint8_t> data;

    friend std::ostream& operator<<(std::ostream& os, const Hash& uuid);

    bool operator==(const Hash& rhs) const;
};

struct TagIdentity {
    std::vector<uint8_t> id;
    uint32_t version;
};
struct Entity {
    std::string name;
    std::string regId;
    std::vector<uint32_t> roles;  // 0:tag-creator, 1:creator, 2:maintainer
};
struct Env {
    OID id;
};
struct ComparisonBase {
    enum class Type { kMaskedEquals = 1, kGreaterOrEquals = 2 } comparison;
};
struct MaskedEqualsComparison : public ComparisonBase {
    std::vector<uint8_t> attributes;
    std::vector<uint8_t> attributesMask;
};
struct GreaterOrEqualsComparison : public ComparisonBase {
    uint32_t value;
};

struct Triple {
    Env environment;
    CborValue measurements;
};

struct TripleBase {
    Env environment;
};

struct CorimValidity {
    uint64_t notBefore;
    uint64_t notAfter;
};

template <typename T>
struct Corim {
    struct Header {
        struct Protected {
            int32_t algId;
            std::string contentType;
            std::vector<uint8_t> kid;
            std::string signerName;
            std::optional<std::string> distributionPointUrl;
        };
        struct UnProtected {
            std::vector<std::vector<uint8_t>> x5b;  // raw DER-encoded certificates
        };
        Protected protectedHeader;
        UnProtected unprotectedHeader;
    };

    Header header;
    T payload;
    std::vector<uint8_t> protectedBytes;
    std::vector<uint8_t> signature;

    explicit Corim(CborValue p_payload_cbor) : payloadCbor(std::move(p_payload_cbor)) {}
    CborValue payloadCbor;
};

inline std::ostream& operator<<(std::ostream& os, const TagIdentity& obj) {
    os << "TagIdentity {\n";
    os << "        id: [";
    for (size_t i = 0; i < obj.id.size(); ++i) {
        if (i > 0) os << ", ";
        os << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(obj.id[i]);
    }
    os << std::dec << "]\n";
    os << "        version: 0x" << std::hex << obj.version << std::dec << "\n";
    os << "      }";
    return os;
}

inline std::ostream& operator<<(std::ostream& os, const Entity& obj) {
    os << "Entity {\n";
    os << "        entity_name: " << obj.name << "\n";
    os << "        reg_id: " << obj.regId << "\n";
    os << "        roles: [";
    for (size_t i = 0; i < obj.roles.size(); ++i) {
        if (i > 0) os << ", ";
        os << "0x" << std::hex << obj.roles[i] << std::dec;
    }
    os << "]\n";
    os << "      }";
    return os;
}

inline std::ostream& operator<<(std::ostream& os, const Env& obj) {
    os << "Env {\n";
    os << "          id: " << obj.id << "\n";
    os << "        }";
    return os;
}

inline std::ostream& operator<<(std::ostream& os, const MaskedEqualsComparison& obj) {
    os << "MaskedEqualsComparison {\n";
    os << "          attributes: [";
    for (size_t i = 0; i < obj.attributes.size(); ++i) {
        if (i > 0) os << ", ";
        os << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(obj.attributes[i]);
    }
    os << std::dec << "]\n";
    os << "          attributesMask: [";
    for (size_t i = 0; i < obj.attributesMask.size(); ++i) {
        if (i > 0) os << ", ";
        os << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(obj.attributesMask[i]);
    }
    os << std::dec << "]\n";
    os << "        }";
    return os;
}

inline std::ostream& operator<<(std::ostream& os, const GreaterOrEqualsComparison& obj) {
    os << "GreaterOrEqualsComparison {\n";
    os << "          value: 0x" << std::hex << obj.value << std::dec << "\n";
    os << "        }";
    return os;
}
}  // namespace intel::dcap::poe::eval_lib::cbor
