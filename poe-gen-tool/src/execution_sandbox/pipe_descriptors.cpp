/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "pipe_descriptors.h"

#include "sandbox_utils.h"

#include <cerrno>
#include <fcntl.h>
#include <utility>

#include <unistd.h>

namespace intel::dcap::poe::gen::detail {
namespace {

void move_descriptor_above_standard_fds(ScopedFd& descriptor, const char* operation) {
    if (descriptor.get() > STDERR_FILENO) return;

    const int duplicate = retry_on_eintr([&] { return ::fcntl(descriptor.get(), F_DUPFD_CLOEXEC, STDERR_FILENO + 1); });
    if (duplicate < 0) throw_sandbox_errno(operation, errno);

    ScopedFd relocated(duplicate);
    const int close_error = descriptor.close();
    if (close_error != 0) throw_sandbox_errno("closing a temporary pipe descriptor", close_error);
    descriptor = std::move(relocated);
}

void create_cloexec_pipe(ScopedFd& reader, ScopedFd& writer, const char* operation) {
    int descriptors[2] = {-1, -1};
    if (::pipe2(descriptors, O_CLOEXEC) != 0) {
        throw_sandbox_errno(operation, errno);
    }

    reader = ScopedFd(descriptors[0]);
    writer = ScopedFd(descriptors[1]);
    move_descriptor_above_standard_fds(reader, "relocating a pipe descriptor");
    move_descriptor_above_standard_fds(writer, "relocating a pipe descriptor");
}

}  // namespace

PipeDescriptors create_pipe_descriptors() {
    PipeDescriptors descriptors;
    create_cloexec_pipe(descriptors.stdin_reader, descriptors.stdin_writer, "creating stdin pipe");
    create_cloexec_pipe(descriptors.stdout_reader, descriptors.stdout_writer, "creating stdout pipe");
    create_cloexec_pipe(descriptors.status_reader, descriptors.status_writer, "creating exec-status pipe");
    return descriptors;
}

void set_nonblocking(int descriptor, const char* operation) {
    const int flags = retry_on_eintr([&] { return ::fcntl(descriptor, F_GETFL); });
    if (flags < 0) throw_sandbox_errno(operation, errno);
    if ((flags & O_NONBLOCK) != 0) return;

    const int result = retry_on_eintr([&] { return ::fcntl(descriptor, F_SETFL, flags | O_NONBLOCK); });
    if (result < 0) throw_sandbox_errno(operation, errno);
}

}  // namespace intel::dcap::poe::gen::detail
