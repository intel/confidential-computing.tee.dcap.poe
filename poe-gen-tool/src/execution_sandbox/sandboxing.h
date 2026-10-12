/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <sys/types.h>

namespace intel::dcap::poe::gen::detail {

struct SandboxIdentity final {
    uid_t nobody_uid;
    gid_t nobody_gid;
};

// Resolves the target account in the launching process so NSS is not called after fork.
[[nodiscard]] SandboxIdentity resolve_sandbox_identity();

// Fork-child only. Setup failures are reported through the existing exec-status
// pipe and terminate the child without running normal C++ cleanup.
void ensure_sandbox(const SandboxIdentity& identity, int status_writer) noexcept;

}  // namespace intel::dcap::poe::gen::detail
