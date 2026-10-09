/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "devid_verification/annotated.h"

#include <cstddef>
#include <vector>

namespace intel::dcap::poe::gen {

[[nodiscard]] std::vector<std::byte>
serialize_annotated_platform_identifiers(const AnnotatedPlatformIdentifiers& annotated_platform_identifiers);

}  // namespace intel::dcap::poe::gen
