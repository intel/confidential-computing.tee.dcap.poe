/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exec_status.h"
#include "scoped_fd.h"

#include <chrono>
#include <filesystem>
#include <optional>
#include <string>
#include <sys/types.h>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen::detail {

struct Exited {
    int code;
};

struct Signaled {
    int signal;
};

using ChildExit = std::variant<Exited, Signaled>;

struct ChildLaunch;

// Owns the parent-side identity and status reader for one direct child.
class ChildHandle final {
public:
    ChildHandle(const ChildHandle&)            = delete;
    ChildHandle& operator=(const ChildHandle&) = delete;

    ChildHandle(ChildHandle&& other) noexcept;
    ChildHandle& operator=(ChildHandle&& other) = delete;

    ~ChildHandle() noexcept;

    // Forks a child that calls execve on executable with the supplied NAME=VALUE
    // environment; it does not search PATH or inherit the parent's environment.
    // Invalid inputs and parent-side launch setup failures throw SandboxError.
    [[nodiscard]] static ChildLaunch launch(const std::filesystem::path& executable,
                                            const std::vector<std::string>& environment, std::chrono::seconds timeout);

    // Returns a borrowed descriptor for polling child setup and exec status, or
    // -1 when the status stream is inactive.
    [[nodiscard]] int exec_status_fd() const noexcept;

    // Processes poll revents for exec_status_fd(), including the group-ready
    // status byte and child-reported setup/exec failures.
    // Throws SandboxError for child-reported setup/exec failures or
    // status-pipe read/protocol errors.
    void advance_exec_status(short revents);

    // True only after EOF with a group-ready byte and no error payload,
    // indicating exec succeeded; remains cached after the status descriptor closes.
    [[nodiscard]] bool exec_succeeded() const noexcept;

    // Non-blockingly observes the direct child without reaping it. Returns
    // std::nullopt until a terminal status is observable, then caches the
    // result until reap(). Throws SandboxError for missing ownership, an
    // unexpected wait status, or a non-EINTR waitid failure.
    [[nodiscard]] std::optional<ChildExit> observe_exit();

    // Sends SIGTERM to the owned direct child PID, regardless of its current
    // process group. ESRCH is treated as an already-gone target; absence of an
    // owned child or any other signaling failure throws SandboxError.
    void terminate_child();

    // Sends SIGKILL to the owned direct child PID and, if established, its
    // original process group. ESRCH is treated as an already-gone target;
    // absence of an owned child or any other signaling failure throws
    // SandboxError.
    void kill_child_and_group();

    // Blocks until the owned direct child terminates, reaps it, and returns
    // Exited{code} or Signaled{signal}. It does not signal the child and
    // relinquishes ownership on success. Throws SandboxError if no child is
    // owned or waiting fails.
    [[nodiscard]] ChildExit reap();

private:
    void disarm_child() noexcept;

    ChildHandle(pid_t child_pid, ScopedFd exec_status) noexcept;

    pid_t child_pid_{-1};
    ExecStatus exec_status_;
    bool group_established_{false};
    std::optional<ChildExit> observed_exit_;
};

struct ChildLaunch {
    ChildHandle child;
    ScopedFd stdin_writer;
    ScopedFd stdout_reader;
    std::chrono::steady_clock::time_point deadline;
};

}  // namespace intel::dcap::poe::gen::detail
