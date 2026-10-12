/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <optional>
#include <span>

namespace intel::dcap::poe::gen::detail {

std::optional<std::size_t> write_without_sigpipe(int fd, std::span<const char> bytes);

}  // namespace intel::dcap::poe::gen::detail
