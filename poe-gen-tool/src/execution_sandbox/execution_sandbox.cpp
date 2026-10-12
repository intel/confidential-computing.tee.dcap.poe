/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "execution_sandbox.h"

#include "child_handle.h"
#include "process_io.h"
#include "process_termination.h"
#include "sandbox_deadline.h"
#include "sandbox_utils.h"

#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <optional>
#include <poll.h>
#include <string>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace intel::dcap::poe::gen {
namespace {

using Clock = std::chrono::steady_clock;

constexpr std::size_t STDOUT_LIMIT = 40u * 1024u;

[[nodiscard]] std::vector<std::string>
resolve_passthrough_environment(const std::vector<std::string>& passthrough_env) {
    std::vector<std::string> environment;
    environment.reserve(passthrough_env.size());
    std::unordered_set<std::string> seen_names;
    seen_names.reserve(passthrough_env.size());

    for (const auto& name : passthrough_env) {
        if (name.empty() || name.find('\0') != std::string::npos || name.find('=') != std::string::npos) {
            throw SandboxError("sandbox environment variable name is invalid");
        }
        if (!seen_names.emplace(name).second) continue;

        const char* const value = std::getenv(name.c_str());
        if (value == nullptr) continue;

        std::string entry = name;
        entry.push_back('=');
        entry.append(value);
        environment.push_back(std::move(entry));
    }

    return environment;
}

void terminate(detail::ProcessIo& process_io, detail::ChildLaunch& launch, detail::TerminationMode mode) noexcept {
    process_io.close();
    try {
        detail::terminate_and_reap(launch.child, mode);
    } catch (...) {
        // Cleanup is best-effort; the caller preserves the primary outcome.
    }
}

struct TimedOut {};
using MonitoringOutcome = std::variant<detail::ChildExit, TimedOut>;

[[nodiscard]] MonitoringOutcome monitor_process(detail::ChildLaunch& launch, detail::ProcessIo& process_io) {
    const auto deadline = launch.deadline;
    std::optional<detail::ChildExit> direct_exit;

    for (;;) {
        const auto now = Clock::now();
        if (now >= deadline) return TimedOut{};

        if (!direct_exit) direct_exit = launch.child.observe_exit();

        if (direct_exit && std::holds_alternative<detail::Signaled>(*direct_exit)) {
            return MonitoringOutcome{*direct_exit};
        }

        const bool exec_succeeded = launch.child.exec_succeeded();
        const bool io_complete    = process_io.complete();
        if (direct_exit && exec_succeeded && io_complete) return MonitoringOutcome{*direct_exit};

        std::array<pollfd, 3> descriptors{{
            {launch.child.exec_status_fd(), POLLIN, 0},
            {process_io.stdin_fd(), POLLOUT, 0},
            {process_io.stdout_fd(), POLLIN, 0},
        }};

        const int poll_timeout = detail::poll_timeout_milliseconds(deadline, Clock::now());
        if (poll_timeout <= 0) return TimedOut{};

        const int poll_result = ::poll(descriptors.data(), static_cast<nfds_t>(descriptors.size()), poll_timeout);
        const int poll_error  = poll_result < 0 ? errno : 0;

        if (poll_result < 0) {
            if (poll_error == EINTR) continue;

            detail::throw_sandbox_errno("poll", poll_error);
        }

        launch.child.advance_exec_status(descriptors[0].revents);
        process_io.advance_stdin(descriptors[1].revents);
        process_io.advance_stdout(descriptors[2].revents);
    }
}

}  // namespace

[[nodiscard]] CompletedProcess run_sandboxed_process(const std::filesystem::path& resolved_executable,
                                                     std::string stdin_data, std::chrono::seconds timeout,
                                                     std::vector<std::string> passthrough_env) {
    if (timeout <= std::chrono::seconds::zero()) {
        throw SandboxError("sandbox timeout must be positive");
    }

    const auto environment = resolve_passthrough_environment(passthrough_env);
    auto launch            = detail::ChildHandle::launch(resolved_executable, environment, timeout);

    detail::ProcessIo process_io{std::move(launch.stdin_writer), std::move(launch.stdout_reader), std::move(stdin_data),
                                 STDOUT_LIMIT};
    MonitoringOutcome monitoring_outcome{TimedOut{}};

    try {
        monitoring_outcome = monitor_process(launch, process_io);

        if (const auto* child_exit = std::get_if<detail::ChildExit>(&monitoring_outcome)) {
            if (const auto* signaled = std::get_if<detail::Signaled>(child_exit)) {
                throw SandboxError("sandbox process terminated by signal " + std::to_string(signaled->signal));
            }
        }
    } catch (...) {
        terminate(process_io, launch, detail::TerminationMode::IMMEDIATE);
        throw;
    }

    if (std::holds_alternative<TimedOut>(monitoring_outcome)) {
        terminate(process_io, launch, detail::TerminationMode::GRACEFUL);
        throw SandboxError("sandbox process timed out");
    }

    try {
        detail::terminate_and_reap(launch.child, detail::TerminationMode::GRACEFUL);
    } catch (const std::exception& error) {
        process_io.close();
        throw SandboxError(std::string{"sandbox cleanup failed: "} + error.what());
    } catch (...) {
        process_io.close();
        throw SandboxError("sandbox cleanup failed");
    }

    const auto& child_exit = std::get<detail::ChildExit>(monitoring_outcome);
    return CompletedProcess{std::move(process_io).take_output(), std::get<detail::Exited>(child_exit).code};
}

}  // namespace intel::dcap::poe::gen
