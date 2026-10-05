/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "platform_identifiers/platform_identifiers.h"

#include <cstddef>
#include <span>
#include <stdexcept>

namespace intel::dcap::poe::gen {

class IdentifiersParseError final : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

[[nodiscard]] PlatformIdentifiers parse_identifiers(std::span<const std::byte> input);

}  // namespace intel::dcap::poe::gen
