/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "intel_dcap_poe.hpp"

namespace intel::dcap::poe::eval {

enum class ExitCode : int {
    kSuccess            = 0,
    kOperationalFailure = 1,
    kInputFailure       = 2,
    kPolicyFailure      = 3,
    kInternalFailure    = 4,
};

[[nodiscard]] ExitCode from_poe_status(PoeStatus status) noexcept;
[[nodiscard]] const char* error_class(PoeStatus status) noexcept;
[[nodiscard]] const char* error_class(ExitCode code) noexcept;

}  // namespace intel::dcap::poe::eval
