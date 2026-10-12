/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "scoped_fd.h"

#include <cerrno>
#include <utility>

#include <unistd.h>

namespace intel::dcap::poe::gen::detail {

ScopedFd::ScopedFd(ScopedFd&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

ScopedFd& ScopedFd::operator=(ScopedFd&& other) noexcept {
    if (this != &other) {
        close();
        fd_ = std::exchange(other.fd_, -1);
    }
    return *this;
}

ScopedFd::~ScopedFd() {
    close();
}

int ScopedFd::close() noexcept {
    if (fd_ < 0) return 0;

    const int fd = std::exchange(fd_, -1);
    if (::close(fd) == 0) return 0;

    const int error = errno;
    return error;
}

}  // namespace intel::dcap::poe::gen::detail
