/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <string_view>

namespace intel::dcap::poe::eval {

#ifndef POE_VERSION
#define POE_VERSION "9.9.9.9-dev"
#endif

constexpr std::string_view PRODUCT_NAME        = "poe-eval-tool";
constexpr std::string_view PRODUCT_VERSION     = POE_VERSION;
constexpr std::string_view PRODUCT_DESCRIPTION = "Intel(R) Platform Ownership Endorsement Evaluator";

}  // namespace intel::dcap::poe::eval
