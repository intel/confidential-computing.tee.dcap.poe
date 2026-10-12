/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "execution_sandbox.h"
#include "process_termination.h"

#include <chrono>
#include <exception>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen::detail {
namespace {

struct CleanupFailure {
    const char* operation;
    std::exception_ptr exception;
};

using CleanupFailures = std::vector<CleanupFailure>;

void record_cleanup_failure(CleanupFailures& failures, const char* operation, std::exception_ptr exception) {
    failures.push_back(CleanupFailure{operation, std::move(exception)});
}

void append_failure_description(std::string& message, const CleanupFailure& failure) {
    message += "; ";
    message += failure.operation;
    message += " failed: ";
    try {
        std::rethrow_exception(failure.exception);
    } catch (const std::exception& error) {
        message += error.what();
    } catch (...) {
        message += "non-standard exception";
    }
}

std::string describe_failures(const CleanupFailures& failures) {
    std::string message{"sandbox child cleanup failed"};
    for (const auto& failure : failures) {
        append_failure_description(message, failure);
    }
    return message;
}

void terminate_gracefully(ChildHandle& child, CleanupFailures& failures) {
    try {
        child.terminate_child();
    } catch (...) {
        record_cleanup_failure(failures, "direct-child SIGTERM", std::current_exception());
    }

    constexpr auto GRACE_PERIOD  = std::chrono::seconds{2};
    constexpr auto POLL_INTERVAL = std::chrono::milliseconds{20};
    const auto deadline          = std::chrono::steady_clock::now() + GRACE_PERIOD;
    const auto poll_duration     = std::chrono::duration_cast<std::chrono::steady_clock::duration>(POLL_INTERVAL);

    while (std::chrono::steady_clock::now() < deadline) {
        try {
            if (child.observe_exit().has_value()) {
                // The grace wait is for the direct child, not arbitrary group members.
                break;
            }
        } catch (...) {
            record_cleanup_failure(failures, "direct-child observation", std::current_exception());
            break;
        }

        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            break;
        }

        const auto next_poll = now + poll_duration;
        try {
            std::this_thread::sleep_until(next_poll < deadline ? next_poll : deadline);
        } catch (...) {
            record_cleanup_failure(failures, "grace-period wait", std::current_exception());
            break;
        }
    }

    try {
        child.kill_child_and_group();
    } catch (...) {
        record_cleanup_failure(failures, "child and group SIGKILL", std::current_exception());
    }
}

}  // namespace

ChildExit terminate_and_reap(ChildHandle& child, TerminationMode mode) {
    CleanupFailures failures;

    if (mode == TerminationMode::GRACEFUL) {
        terminate_gracefully(child, failures);
    } else {
        try {
            child.kill_child_and_group();
        } catch (...) {
            record_cleanup_failure(failures, "child and group SIGKILL", std::current_exception());
        }
    }

    std::optional<ChildExit> child_exit;
    try {
        child_exit.emplace(child.reap());
    } catch (...) {
        record_cleanup_failure(failures, "direct-child reap", std::current_exception());
    }

    if (!failures.empty()) {
        throw SandboxError{describe_failures(failures)};
    }

    return std::move(*child_exit);
}

}  // namespace intel::dcap::poe::gen::detail
