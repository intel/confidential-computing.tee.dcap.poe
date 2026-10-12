/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

namespace intel::dcap::poe::gen::detail {

class ScopedFd final {
public:
    ScopedFd() = default;
    explicit ScopedFd(int fd) noexcept : fd_(fd) {}

    ScopedFd(const ScopedFd&)            = delete;
    ScopedFd& operator=(const ScopedFd&) = delete;

    ScopedFd(ScopedFd&& other) noexcept;
    ScopedFd& operator=(ScopedFd&& other) noexcept;

    ~ScopedFd();

    [[nodiscard]] int get() const noexcept { return fd_; }

    int close() noexcept;

private:
    int fd_{-1};
};

}  // namespace intel::dcap::poe::gen::detail
