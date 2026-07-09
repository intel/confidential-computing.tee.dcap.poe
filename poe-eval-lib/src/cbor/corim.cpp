/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor/corim.h"

#include "cbor/generic_cbor_parser.h"
#include <sstream>
#include <iomanip>

namespace intel::dcap::poe::eval_lib::cbor {

std::ostream& operator<<(std::ostream& os, const OID& uuid) {
    os << "[ ";
    for (size_t i = 0; i < uuid.data.size(); ++i) {
        if (i > 0) os << ", ";
        os << "0x" << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(uuid.data[i]);
    }
    os << std::dec << " ]";
    return os;
}

bool OID::operator==(const OID& rhs) const {
    return data == rhs.data;
}

std::ostream& operator<<(std::ostream& os, const Hash& hash) {
    os << "Hash { alg: ";
    switch (hash.alg) {
        case HashAlg::kNone:
            os << "None";
            break;
        case HashAlg::kSha256:
            os << "SHA256";
            break;
        case HashAlg::kSha384:
            os << "SHA384";
            break;
    }
    os << ", data: [";
    for (size_t i = 0; i < hash.data.size(); ++i) {
        if (i > 0) os << " ";
        os << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash.data[i]);
    }
    os << std::dec << "] }";
    return os;
}

bool Hash::operator==(const Hash& rhs) const {
    return alg == rhs.alg && data == rhs.data;
}

}  // namespace intel::dcap::poe::eval_lib::cbor
