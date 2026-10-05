/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "id_types.h"

#include <chrono>
#include <cstddef>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace intel::dcap::poe::gen {

class PcmParseError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

/// A structurally validated but unauthenticated PCM.
/// Authentication must succeed before these identifiers become a PCM-authenticated platform binding.
struct ParsedPcm {
    PlatformInstanceId piid;
    std::vector<DeviceId> device_ids;
    std::chrono::sys_seconds issue_date;
    std::chrono::sys_seconds next_update;

    /// Compact UTF-8 platformComposition bytes retaining parsed object-member and array order.
    std::vector<std::byte> signed_bytes;

    /// Hexadecimal transport text; signature shape and authenticity are verified separately.
    std::string signature_hex;

    /// Base64-DER transport entries in source order; certificate decoding and validation happen separately.
    std::vector<std::string> issuer_certificate_chain;
};

[[nodiscard]] ParsedPcm parse_pcm(std::span<const std::byte> input);

}  // namespace intel::dcap::poe::gen
