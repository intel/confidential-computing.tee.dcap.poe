/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sandboxing.h"

#include "exec_status.h"
#include "sandbox_utils.h"

#include <cerrno>
#include <grp.h>
#include <pwd.h>

#include <sys/prctl.h>
#include <sys/types.h>
#include <unistd.h>

namespace intel::dcap::poe::gen::detail {
namespace {

[[noreturn]] void throw_identity_lookup_error(int error) {
    throw_sandbox_errno("looking up nobody account", error);
}

void drop_groups(int status_writer) {
    const int supplementary_group_count = ::getgroups(0, nullptr);
    if (supplementary_group_count < 0) {
        const int error = errno;
        ExecStatus::report_failure(status_writer, "child getgroups", error);
    }
    if (supplementary_group_count > 0 && ::setgroups(0, nullptr) != 0) {
        const int error = errno;
        ExecStatus::report_failure(status_writer, "child setgroups", error);
    }
}

void drop_privileges(const SandboxIdentity& identity, int status_writer) {
    if (::setresgid(identity.nobody_gid, identity.nobody_gid, identity.nobody_gid) != 0) {
        const int error = errno;
        ExecStatus::report_failure(status_writer, "child setresgid", error);
    }

    if (::setresuid(identity.nobody_uid, identity.nobody_uid, identity.nobody_uid) != 0) {
        const int error = errno;
        ExecStatus::report_failure(status_writer, "child setresuid", error);
    }
}

}  // namespace

SandboxIdentity resolve_sandbox_identity() {
    errno                              = 0;
    const struct passwd* const account = ::getpwnam("nobody");
    if (account == nullptr) {
        const int error = errno != 0 ? errno : ENOENT;
        throw_identity_lookup_error(error);
    }
    if (account->pw_uid == 0 || account->pw_gid == 0) throw_identity_lookup_error(EINVAL);

    return {account->pw_uid, account->pw_gid};
}

void ensure_sandbox(const SandboxIdentity& identity, int status_writer) noexcept {
    drop_groups(status_writer);
    drop_privileges(identity, status_writer);

    if (::prctl(PR_SET_NO_NEW_PRIVS, 1UL, 0UL, 0UL, 0UL) != 0) {
        const int error = errno;
        ExecStatus::report_failure(status_writer, "child prctl(PR_SET_NO_NEW_PRIVS)", error);
    }
}

}  // namespace intel::dcap::poe::gen::detail
