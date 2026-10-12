/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "scoped_fd.h"

namespace intel::dcap::poe::gen::detail {

// Owns the endpoints for the child stdin, stdout, and exec-status pipes.
struct PipeDescriptors {
    ScopedFd stdin_reader;
    ScopedFd stdin_writer;
    ScopedFd stdout_reader;
    ScopedFd stdout_writer;
    ScopedFd status_reader;
    ScopedFd status_writer;
};

[[nodiscard]] PipeDescriptors create_pipe_descriptors();
void set_nonblocking(int descriptor, const char* operation);

}  // namespace intel::dcap::poe::gen::detail
