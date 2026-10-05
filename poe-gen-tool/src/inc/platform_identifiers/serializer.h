/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "platform_identifiers/platform_identifiers.h"

#include <cstddef>
#include <vector>

namespace intel::dcap::poe::gen {

[[nodiscard]] std::vector<std::byte> serialize_platform_identifiers(const PlatformIdentifiers& identifiers);

}  // namespace intel::dcap::poe::gen
