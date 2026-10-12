/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "child_process.h"

#include "exec_status.h"
#include "sandbox_utils.h"
#include "sandboxing.h"

#include <cerrno>
#include <utility>

#include <unistd.h>

namespace intel::dcap::poe::gen::detail {

ChildProcess::ChildProcess(PipeDescriptors descriptors, SandboxIdentity identity) noexcept
    : pipe_descriptors_(std::move(descriptors)), sandbox_identity_(identity) {}

PipeDescriptors ChildProcess::take_pipe_descriptors() noexcept {
    return std::move(pipe_descriptors_);
}

[[noreturn]] void ChildProcess::run_child(char* executable_path, char* const argv[], char* const envp[]) noexcept {
    const int setpgid_result = retry_on_eintr([] { return ::setpgid(0, 0); });
    if (setpgid_result < 0) {
        const int error = errno;
        if (!report_group_status(false)) ::_exit(127);
        report_failure("child setpgid", error);
    }
    if (!report_group_status(true)) ::_exit(127);

    duplicate_descriptor(pipe_descriptors_.stdin_reader.get(), STDIN_FILENO, "child dup2 stdin");
    duplicate_descriptor(pipe_descriptors_.stdout_writer.get(), STDOUT_FILENO, "child dup2 stdout");
    close_descriptors();

    ensure_sandbox();
    ::execve(executable_path, argv, envp);
    const int error = errno;
    report_failure("execve", error);
}

[[nodiscard]] bool ChildProcess::report_group_status(bool group_established) noexcept {
    return ExecStatus::report_group_status(pipe_descriptors_.status_writer.get(), group_established);
}

[[noreturn]] void ChildProcess::report_failure(const char* operation, int error) noexcept {
    ExecStatus::report_failure(pipe_descriptors_.status_writer.get(), operation, error);
}

void ChildProcess::close_descriptor(ScopedFd& descriptor) noexcept {
    const int error = descriptor.close();
    if (error == 0) return;

    // On Linux close() releases the descriptor even when interrupted.
    if (error == EINTR) return;
    report_failure("child close", error);
}

void ChildProcess::duplicate_descriptor(int source, int destination, const char* operation) noexcept {
    const int result = retry_on_eintr([&] { return ::dup2(source, destination); });
    if (result < 0) {
        const int error = errno;
        report_failure(operation, error);
    }
}

void ChildProcess::close_descriptors() noexcept {
    close_descriptor(pipe_descriptors_.status_reader);
    close_descriptor(pipe_descriptors_.stdin_writer);
    close_descriptor(pipe_descriptors_.stdout_reader);
    close_descriptor(pipe_descriptors_.stdin_reader);
    close_descriptor(pipe_descriptors_.stdout_writer);
}

void ChildProcess::ensure_sandbox() noexcept {
    detail::ensure_sandbox(sandbox_identity_, pipe_descriptors_.status_writer.get());
}

}  // namespace intel::dcap::poe::gen::detail
