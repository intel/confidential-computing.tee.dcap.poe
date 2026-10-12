/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <chrono>

namespace intel::dcap::poe::gen::detail {

using SandboxClock = std::chrono::steady_clock;

inline constexpr auto POLL_HEARTBEAT = std::chrono::milliseconds{50};

[[nodiscard]] inline SandboxClock::time_point make_deadline(SandboxClock::time_point started_at,
                                                            std::chrono::seconds timeout) noexcept {
    // Bound before converting the caller's seconds to steady-clock ticks.
    const auto maximum_timeout = std::chrono::duration_cast<std::chrono::seconds>(SandboxClock::duration::max());
    if (timeout > maximum_timeout) return SandboxClock::time_point::max();

    const auto budget       = std::chrono::duration_cast<SandboxClock::duration>(timeout);
    const auto latest_start = SandboxClock::time_point::max() - budget;
    if (started_at > latest_start) return SandboxClock::time_point::max();
    return started_at + budget;
}

[[nodiscard]] inline int poll_timeout_milliseconds(SandboxClock::time_point deadline,
                                                   SandboxClock::time_point now) noexcept {
    if (now >= deadline) return 0;

    constexpr auto HEARTBEAT = std::chrono::duration_cast<SandboxClock::duration>(POLL_HEARTBEAT);
    if (now < deadline - HEARTBEAT) return static_cast<int>(POLL_HEARTBEAT.count());

    const auto remaining = deadline - now;
    return static_cast<int>(std::chrono::ceil<std::chrono::milliseconds>(remaining).count());
}

}  // namespace intel::dcap::poe::gen::detail
