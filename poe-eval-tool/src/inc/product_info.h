/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string_view>

namespace intel::dcap::poe::eval {

#ifndef POE_VERSION
#error "POE_VERSION must be defined"
#endif

constexpr std::string_view PRODUCT_NAME        = "poe-eval-tool";
constexpr std::string_view PRODUCT_VERSION     = POE_VERSION;
constexpr std::string_view PRODUCT_DESCRIPTION = "Intel(R) Platform Ownership Endorsement Evaluator";

}  // namespace intel::dcap::poe::eval
