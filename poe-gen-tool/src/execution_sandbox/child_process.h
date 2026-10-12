/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "pipe_descriptors.h"
#include "sandboxing.h"

namespace intel::dcap::poe::gen::detail {

// Owns pipe descriptors for child-side setup after fork.
class ChildProcess final {
public:
    // Takes ownership of the descriptors used by child setup and the parent launch.
    ChildProcess(PipeDescriptors descriptors, SandboxIdentity identity) noexcept;
    ChildProcess(const ChildProcess&)            = delete;
    ChildProcess& operator=(const ChildProcess&) = delete;
    ChildProcess(ChildProcess&&)                 = delete;
    ChildProcess& operator=(ChildProcess&&)      = delete;

    // Transfers the parent's descriptors back to the launch path after fork.
    [[nodiscard]] PipeDescriptors take_pipe_descriptors() noexcept;

    // Called in the forked child with its inherited pipe descriptors.
    [[noreturn]] void run_child(char* executable_path, char* const argv[], char* const envp[]) noexcept;

private:
    [[nodiscard]] bool report_group_status(bool group_established) noexcept;
    [[noreturn]] void report_failure(const char* operation, int error) noexcept;
    void close_descriptor(ScopedFd& descriptor) noexcept;
    void duplicate_descriptor(int source, int destination, const char* operation) noexcept;
    void close_descriptors() noexcept;
    void ensure_sandbox() noexcept;

    PipeDescriptors pipe_descriptors_;
    SandboxIdentity sandbox_identity_;
};

}  // namespace intel::dcap::poe::gen::detail
