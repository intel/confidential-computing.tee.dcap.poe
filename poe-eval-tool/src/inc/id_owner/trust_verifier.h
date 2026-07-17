/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <ctime>
#include <string>

namespace intel::dcap::poe::eval {

void verify_trust_anchor(const std::string& pem_chain, const std::string& anchor_str, std::time_t verification_time);

}  // namespace intel::dcap::poe::eval
