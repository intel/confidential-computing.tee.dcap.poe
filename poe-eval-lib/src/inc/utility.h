/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <openssl/x509.h>
#include <chrono>
#include <span>
#include <string>

namespace intel::dcap::poe::eval_lib {

bool is_valid_piid_length(std::size_t length);

std::string bytes_to_piid(std::span<const std::byte> bytes);

std::chrono::system_clock::time_point asn1_time_to_time_point(const ASN1_TIME* time);

}  // namespace intel::dcap::poe::eval_lib
