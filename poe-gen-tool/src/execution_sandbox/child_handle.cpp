/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "child_handle.h"

#include "child_process.h"
#include "execution_sandbox.h"
#include "pipe_descriptors.h"
#include "process_termination.h"
#include "sandbox_deadline.h"
#include "sandbox_utils.h"
#include "sandboxing.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <optional>
#include <poll.h>
#include <string>
#include <utility>
#include <vector>

#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

namespace intel::dcap::poe::gen::detail {
namespace {

int signal_target(pid_t target, int posix_signal) noexcept {
    const int result = retry_on_eintr([&] { return ::kill(target, posix_signal); });
    if (result == 0) return 0;

    const int error = errno;
    return error == ESRCH ? 0 : error;
}

ChildExit decode_siginfo(const siginfo_t& info) {
    if (info.si_code == CLD_EXITED) return Exited{info.si_status};
    if (info.si_code == CLD_KILLED || info.si_code == CLD_DUMPED) return Signaled{info.si_status};
    throw SandboxError("sandbox waitid returned an unexpected child status");
}

}  // namespace

[[nodiscard]] ChildLaunch ChildHandle::launch(const std::filesystem::path& executable,
                                              const std::vector<std::string>& environment,
                                              std::chrono::seconds timeout) {
    std::string path_str = executable.string();
    std::vector<char*> envp_storage;

    if (path_str.find('\0') != std::string::npos) {
        throw SandboxError("sandbox executable path contains a NUL byte");
    }

    for (const std::string& entry : environment) {
        if (entry.find('\0') != std::string::npos) {
            throw SandboxError("sandbox environment entry contains a NUL byte");
        }
        const std::size_t separator = entry.find('=');
        if (separator == std::string::npos || separator == 0) {
            throw SandboxError("sandbox environment entries must have a non-empty NAME=VALUE name");
        }
    }

    envp_storage.reserve(environment.size() + 1);
    for (const std::string& entry : environment) {
        envp_storage.push_back(const_cast<char*>(entry.c_str()));
    }
    envp_storage.push_back(nullptr);

    char* executable_argument = const_cast<char*>(path_str.c_str());
    char* argv_storage[]      = {executable_argument, nullptr};
    char* const* envp         = envp_storage.data();

    const SandboxIdentity identity = resolve_sandbox_identity();
    ChildProcess process(create_pipe_descriptors(), identity);

    const SandboxClock::time_point started_at = SandboxClock::now();
    const auto deadline                       = make_deadline(started_at, timeout);
    const pid_t child_pid                     = ::fork();
    if (child_pid == 0) process.run_child(executable_argument, argv_storage, envp);
    if (child_pid < 0) {
        throw_sandbox_errno("fork", errno);
    }

    PipeDescriptors descriptors = process.take_pipe_descriptors();
    ChildHandle child(child_pid, std::move(descriptors.status_reader));
    try {
        descriptors.status_writer.close();
        descriptors.stdin_reader.close();
        descriptors.stdout_writer.close();

        // Wait for the child to establish process group within the execution budget.
        for (;;) {
            const int poll_timeout = poll_timeout_milliseconds(deadline, SandboxClock::now());
            if (poll_timeout <= 0) throw SandboxError("sandbox process timed out");

            pollfd status_descriptor{child.exec_status_fd(), POLLIN, 0};
            const int poll_result = ::poll(&status_descriptor, 1, poll_timeout);
            if (poll_result < 0) {
                const int error = errno;
                if (error == EINTR) continue;
                throw_sandbox_errno("polling child process-group status", error);
            }
            if (poll_result == 0) continue;

            child.advance_exec_status(status_descriptor.revents);
            if (child.group_established_) break;
        }

        set_nonblocking(child.exec_status_fd(), "setting exec-status pipe nonblocking");
        set_nonblocking(descriptors.stdin_writer.get(), "setting stdin pipe nonblocking");
        set_nonblocking(descriptors.stdout_reader.get(), "setting stdout pipe nonblocking");

        return ChildLaunch{std::move(child), std::move(descriptors.stdin_writer), std::move(descriptors.stdout_reader),
                           deadline};
    } catch (...) {
        descriptors.stdin_writer.close();
        descriptors.stdout_reader.close();
        try {
            (void)terminate_and_reap(child, TerminationMode::IMMEDIATE);
        } catch (...) {
            // Preserve the launch error if cleanup also fails.
        }
        throw;
    }
}

void ChildHandle::disarm_child() noexcept {
    child_pid_         = -1;
    group_established_ = false;
    observed_exit_.reset();
}

// This is an ownership transfer, not a copy of a child identity. ExecStatus's
// move transfers the reader and parser state, the observation cache moves with
// the sole owner, and the source's process identity is disarmed afterward.
ChildHandle::ChildHandle(ChildHandle&& other) noexcept
    : child_pid_(other.child_pid_), exec_status_(std::move(other.exec_status_)),
      group_established_(other.group_established_), observed_exit_(std::move(other.observed_exit_)) {
    other.disarm_child();
}

// Safe adoption after fork records the already-owned PID without allocation or
// duplication; the status descriptor is transferred into the sole owner.
ChildHandle::ChildHandle(pid_t child_pid, ScopedFd exec_status) noexcept
    : child_pid_(child_pid), exec_status_(std::move(exec_status)) {}

ChildHandle::~ChildHandle() noexcept {
    if (child_pid_ <= 0) return;

    const pid_t owned_pid = child_pid_;
    bool may_signal       = true;
    siginfo_t info{};
    const int wait_result = retry_on_eintr([&] {
        info = {};
        return ::waitid(P_PID, static_cast<id_t>(owned_pid), &info, WEXITED | WNOHANG | WNOWAIT);
    });
    if (errno == ECHILD) return;

    if (wait_result == 0 && info.si_pid != 0 && info.si_pid != owned_pid) may_signal = false;

    if (may_signal) {
        try {
            kill_child_and_group();
        } catch (...) {
        }
    }
}

int ChildHandle::exec_status_fd() const noexcept {
    return exec_status_.fd();
}

void ChildHandle::advance_exec_status(short revents) {
    std::optional<ExecFailure> failure;
    try {
        failure = exec_status_.advance(revents);
    } catch (...) {
        if (exec_status_.group_established() || exec_status_.exec_succeeded()) group_established_ = true;
        throw;
    }

    if (exec_status_.group_established() || exec_status_.exec_succeeded()) group_established_ = true;

    if (failure.has_value()) {
        const ExecFailure& exec_failure = *failure;
        if (exec_failure.group_established) group_established_ = true;
        throw SandboxError(exec_failure.error_message);
    }
}

bool ChildHandle::exec_succeeded() const noexcept {
    return exec_status_.exec_succeeded();
}

std::optional<ChildExit> ChildHandle::observe_exit() {
    if (observed_exit_) return observed_exit_;
    if (child_pid_ <= 0) throw SandboxError("sandbox child has no owned process to observe");

    siginfo_t info{};
    const int result = retry_on_eintr([&] {
        info = {};
        return ::waitid(P_PID, static_cast<id_t>(child_pid_), &info, WEXITED | WNOHANG | WNOWAIT);
    });
    if (result != 0) throw_sandbox_errno("waitid", errno);

    if (info.si_pid == 0) return std::nullopt;
    if (info.si_pid != child_pid_) throw SandboxError("sandbox waitid returned an unexpected child PID");

    observed_exit_ = decode_siginfo(info);
    return observed_exit_;
}

void ChildHandle::terminate_child() {
    if (child_pid_ <= 0) throw SandboxError("sandbox child has no owned process to signal");

    const int error = signal_target(child_pid_, SIGTERM);
    if (error != 0) throw_sandbox_errno("sending SIGTERM to direct child PID", error);
}

void ChildHandle::kill_child_and_group() {
    if (child_pid_ <= 0) throw SandboxError("sandbox child has no owned process to signal");

    const int group_error = group_established_ ? signal_target(-child_pid_, SIGKILL) : 0;
    const int child_error = signal_target(child_pid_, SIGKILL);

    if (group_error != 0) throw_sandbox_errno("sending SIGKILL to child process group", group_error);
    if (child_error != 0) throw_sandbox_errno("sending SIGKILL to direct child PID", child_error);
}

ChildExit ChildHandle::reap() {
    if (child_pid_ <= 0) throw SandboxError("sandbox child has no owned process to reap");

    siginfo_t info{};
    const int result = retry_on_eintr([&] {
        info = {};
        return ::waitid(P_PID, static_cast<id_t>(child_pid_), &info, WEXITED);
    });

    if (result != 0) throw_sandbox_errno("waitid", errno);
    if (info.si_pid != child_pid_) throw SandboxError("sandbox waitid returned an unexpected child PID");

    disarm_child();

    return decode_siginfo(info);
}

}  // namespace intel::dcap::poe::gen::detail
