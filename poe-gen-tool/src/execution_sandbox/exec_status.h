/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "scoped_fd.h"

#include <array>
#include <cstddef>
#include <optional>
#include <string>

namespace intel::dcap::poe::gen::detail {

inline constexpr std::size_t EXEC_FAILURE_BUFFER_SIZE = 512;

struct ExecFailure final {
    bool group_established{false};
    std::string error_message;
};

// Owns the CLOEXEC status reader, its partial-message parser state, and the
// cached failure and clean-exec states. ChildHandle interprets parsed failures
// and remains the sole owner of process-group state.
class ExecStatus final {
public:
    explicit ExecStatus(ScopedFd reader) noexcept;

    ExecStatus(const ExecStatus&)            = delete;
    ExecStatus& operator=(const ExecStatus&) = delete;

    ExecStatus(ExecStatus&& other) noexcept;
    ExecStatus& operator=(ExecStatus&& other) = delete;

    [[nodiscard]] int fd() const noexcept;
    [[nodiscard]] bool group_established() const noexcept;
    [[nodiscard]] bool exec_succeeded() const noexcept;

    // Writes 0x01 when established and 0x00 otherwise; returns false on failure.
    [[nodiscard]] static bool report_group_status(int status_writer, bool group_established) noexcept;

    // Fork-child only: write a native int errno and bounded NUL-terminated
    // operation after the group-status byte using async-signal-safe operations, then exit.
    [[noreturn]] static void report_failure(int status_writer, const char* operation, int error) noexcept;

    // Returns a bounded failure as soon as the first NUL after the errno prefix is read;
    // failure frames do not wait for pipe EOF. HUP only triggers a read; clean-exec
    // confirmation requires EOF after a lone 0x01 group-ready byte.
    [[nodiscard]] std::optional<ExecFailure> advance(short revents);

private:
    ScopedFd reader_;
    std::array<unsigned char, EXEC_FAILURE_BUFFER_SIZE> failure_buffer_{};
    std::size_t bytes_read_{0};
    std::optional<ExecFailure> cached_failure_;
    bool exec_succeeded_{false};
};

}  // namespace intel::dcap::poe::gen::detail
