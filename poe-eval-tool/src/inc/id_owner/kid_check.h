/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

struct KidCheckResult {
    bool matched = false;
    std::vector<uint8_t> kid;
    std::vector<uint8_t> thumbprint;
};

KidCheckResult perform_kid_check(const std::vector<std::byte>& poe_bytes);

}  // namespace intel::dcap::poe::eval
