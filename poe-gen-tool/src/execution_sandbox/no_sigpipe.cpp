/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "no_sigpipe.h"

#include "sandbox_utils.h"

#include <cerrno>
#include <exception>
#include <pthread.h>
#include <signal.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

namespace intel::dcap::poe::gen::detail {
namespace {

struct SigpipeState {
    sigset_t sigpipe_set;
    sigset_t previous_mask;
};

void block_sigpipe(SigpipeState& state) {
    if (::sigemptyset(&state.sigpipe_set) != 0) {
        const int error = errno;
        throw_sandbox_errno("preparing the SIGPIPE mask", error);
    }
    if (::sigaddset(&state.sigpipe_set, SIGPIPE) != 0) {
        const int error = errno;
        throw_sandbox_errno("preparing the SIGPIPE mask", error);
    }

    const int error = ::pthread_sigmask(SIG_BLOCK, &state.sigpipe_set, &state.previous_mask);
    if (error != 0) throw_sandbox_errno("blocking SIGPIPE", error);
}

void restore_sigpipe(const SigpipeState& state) {
    const int error = ::pthread_sigmask(SIG_SETMASK, &state.previous_mask, nullptr);
    if (error != 0) throw_sandbox_errno("restoring the calling thread's signal mask", error);
}

bool check_pending_sigpipe() {
    sigset_t pending_signals;
    if (::sigpending(&pending_signals) != 0) {
        const int error = errno;
        throw_sandbox_errno("checking pending SIGPIPE", error);
    }

    const int was_pending = ::sigismember(&pending_signals, SIGPIPE);
    if (was_pending < 0) {
        const int error = errno;
        throw_sandbox_errno("checking pending SIGPIPE", error);
    }
    return was_pending == 1;
}

void consume_new_sigpipe(const SigpipeState& state) {
    const timespec no_wait{};
    const int waited_signal = retry_on_eintr([&] { return ::sigtimedwait(&state.sigpipe_set, nullptr, &no_wait); });
    if (waited_signal == SIGPIPE) return;
    if (waited_signal >= 0) {
        throw_sandbox_errno("consuming the newly generated SIGPIPE", EINVAL);
    }

    const int error = errno;
    if (error == EAGAIN) return;
    throw_sandbox_errno("consuming the newly generated SIGPIPE", error);
}

std::optional<std::size_t> write_once(int fd, std::span<const char> bytes, const SigpipeState& state) {
    const bool had_pending_sigpipe = check_pending_sigpipe();

    const ssize_t written = ::write(fd, bytes.data(), bytes.size());
    if (written > 0) return static_cast<std::size_t>(written);
    if (written == 0) return std::nullopt;

    const int error = errno;
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) return std::nullopt;
    if (error == EPIPE && !had_pending_sigpipe) consume_new_sigpipe(state);
    throw_sandbox_errno("writing child stdin", error);
}

}  // namespace

// The per-thread mask prevents SIGPIPE from terminating the caller without
// changing the process-wide disposition.
std::optional<std::size_t> write_without_sigpipe(int fd, std::span<const char> bytes) {
    SigpipeState sigpipe_state{};
    block_sigpipe(sigpipe_state);

    std::exception_ptr operation_exception;
    std::optional<std::size_t> progress;
    try {
        progress = write_once(fd, bytes, sigpipe_state);
    } catch (...) {
        operation_exception = std::current_exception();
    }

    restore_sigpipe(sigpipe_state);
    if (operation_exception) std::rethrow_exception(operation_exception);
    return progress;
}

}  // namespace intel::dcap::poe::gen::detail
