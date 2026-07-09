/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <openssl/x509.h>

#include <cstdint>
#include <span>
#include <string>
#include <stdexcept>

namespace intel::dcap::poe::shared {

enum class QuoteVersion : std::uint16_t {
    kSgxV3 = 3,
    kTdxV4 = 4,
    kTdxV5 = 5,
};

enum class TEEType : std::uint32_t {
    kSgx = 0x00,
    kTdx = 0x81,
};

struct Quote {
    TEEType teeType;
    QuoteVersion version;
    std::string pckLeafSubject;
    std::string platformInstanceId;
    std::string fmspc;
    std::string pceId;
    std::string sgxType;
    std::string cpuSvn;
    std::uint16_t pceSvn;
};

class ParserException : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class UnsupportedQuoteVersionException : public ParserException {
public:
    using ParserException::ParserException;
};

class InvalidFormatException : public ParserException {
public:
    using ParserException::ParserException;
};

/**
 * Binary quote parser. Supports SGX Quote V3, TDX Quote V4, and TDX Quote V5.
 * Parses the raw bytes directly, extracting SGX extension fields and leaf Common Name.
 *
 * Returns Quote on success, or throws ParserException on failure.
 */
Quote parse_quote(std::span<const std::byte> quote_bytes);

}  // namespace intel::dcap::poe::shared
