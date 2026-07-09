/*
 * Copyright (c) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstdint>
#include <span>
#include <string>

namespace intel::dcap::poe::shared {

struct PemChainInfo {
    std::string pckLeafSubject;
    std::string platformInstanceId;
    std::string fmspc;
    std::string pceId;
    std::string sgxType;
    std::string cpuSvn;
    std::uint16_t pceSvn;
};

PemChainInfo parse_certification(std::span<const std::byte> certification_bytes);

}  // namespace intel::dcap::poe::shared
