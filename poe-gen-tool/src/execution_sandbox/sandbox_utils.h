/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "execution_sandbox.h"
#include "format.h"

#include <cerrno>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>

namespace intel::dcap::poe::gen::detail {

// For calls that report interruption with a negative result and errno == EINTR.
// Deadline-aware polling and nonblocking-I/O progress remain caller-managed.
template <typename Operation>
auto retry_on_eintr(Operation&& operation) {
    for (;;) {
        errno = 0;
        auto result = operation();
        if (result >= 0 || errno != EINTR) return result;
    }
}

[[noreturn]] inline void throw_sandbox_errno(std::string_view operation, int error) {
    std::string message = shared::format("sandbox {} failed", operation);
    if (error == 0) throw SandboxError(std::move(message));

    const std::string description = std::error_code{error, std::generic_category()}.message();
    if (!description.empty()) {
        message += ": ";
        message += description;
    }

    throw SandboxError(std::move(message));
}

}  // namespace intel::dcap::poe::gen::detail
