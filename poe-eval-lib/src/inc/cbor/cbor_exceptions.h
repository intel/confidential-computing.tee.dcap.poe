/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <stdexcept>

namespace intel::dcap::poe::eval_lib::cbor {

// ParseException signals malformed/adversarial input data — it is a runtime
// condition (external input), not a programming logic error, hence runtime_error.
class ParseException : public std::runtime_error {
public:
    explicit ParseException(const std::string& message) : std::runtime_error(message) {}
};

}  // namespace intel::dcap::poe::eval_lib::cbor
