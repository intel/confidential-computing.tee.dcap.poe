/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "atomic_file.h"

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>

#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

namespace intel::dcap::poe::gen {

namespace {

constexpr mode_t kDefaultMode = 0600;

[[noreturn]] void throw_errno(const char* what, const std::string& path, int err) {
    throw std::runtime_error(
        std::string(what) + " '" + path + "': " + std::strerror(err));
}

// RAII for the temp fd: closes the fd and removes the temp file unless
// disarmed. Lets every error path simply throw without manual cleanup.
struct TmpFileGuard {
    int         fd;
    std::string tmp_path;  // owned: outlives any caller-side string
    bool        armed = true;
    ~TmpFileGuard() {
        if (fd >= 0) ::close(fd);
        if (armed) {
            std::error_code ec;
            std::filesystem::remove(tmp_path, ec);
        }
    }
};

// Mode to mirror onto the temp file when the destination already exists.
// std::nullopt means the destination is new; keep the temp file's freshly
// created mode (kDefaultMode further restricted by umask).
// Uses lstat (not stat) so a symlinked destination yields the link's own
// mode rather than the link target's: rename(2) replaces the link itself,
// so reading the target's mode would be both wrong and a footgun.
std::optional<mode_t> mode_to_preserve(const std::string& out_path) {
    struct stat st{};
    if (::lstat(out_path.c_str(), &st) != 0) return std::nullopt;
    if (!S_ISREG(st.st_mode)) return std::nullopt;
    return st.st_mode & 07777;
}

}  // namespace

void atomic_write_file(const std::string& out_path, const std::vector<uint8_t>& bytes,
                       std::optional<mode_t> force_mode) {
    std::error_code ec;
    const auto st = std::filesystem::symlink_status(out_path, ec);
    if (!ec && std::filesystem::exists(st) &&
        !std::filesystem::is_regular_file(st) &&
        !std::filesystem::is_symlink(st)) {
        throw std::runtime_error("Output path is not a regular file: '" + out_path + "'");
    }

    const std::optional<mode_t> target_mode =
        force_mode.has_value() ? force_mode : mode_to_preserve(out_path);
    const std::string           tmp_path   = out_path + ".tmp";

    TmpFileGuard g{
        ::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC | O_NOFOLLOW, kDefaultMode),
        tmp_path};
    if (g.fd < 0) throw_errno("Cannot open output file", tmp_path, errno);

    const auto* p    = bytes.data();
    size_t      left = bytes.size();
    while (left > 0) {
        const ssize_t n = ::write(g.fd, p, left);
        if (n < 0) {
            if (errno == EINTR) continue;
            throw_errno("Write failed on output file", tmp_path, errno);
        }
        p    += n;
        left -= static_cast<size_t>(n);
    }

    // force_mode wins (exact mode for secrets, umask-independent); otherwise
    // mirror an existing destination's mode, even when it equals kDefaultMode
    // (which a hostile umask could otherwise narrow).
    if (target_mode.has_value() && ::fchmod(g.fd, *target_mode) != 0) {
        throw_errno("Cannot set mode on temp file", tmp_path, errno);
    }
    if (::fsync(g.fd) != 0) {
        throw_errno("fsync failed for output file", tmp_path, errno);
    }
    if (::close(g.fd) != 0) {
        const int err = errno;
        g.fd = -1;  // already closed; don't double-close in dtor
        throw_errno("close failed for output file", tmp_path, err);
    }
    g.fd = -1;

    if (std::rename(tmp_path.c_str(), out_path.c_str()) != 0) {
        throw_errno("Cannot rename temp file into place", out_path, errno);
    }
    g.armed = false;  // tmp_path no longer exists

    // fsync the parent directory so the rename is durable across power loss.
    // Best-effort: errors here cannot un-do the rename, but we surface them
    // so callers know durability is not guaranteed.
    const std::string parent =
        std::filesystem::path(out_path).parent_path().string();
    const int dir_fd = ::open(parent.empty() ? "." : parent.c_str(),
                              O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd < 0) {
        throw_errno("Cannot open parent directory for fsync", out_path, errno);
    }
    const int fsync_rc = ::fsync(dir_fd);
    const int fsync_errno = errno;
    ::close(dir_fd);
    if (fsync_rc != 0) {
        throw_errno("fsync failed for parent directory of", out_path, fsync_errno);
    }
}

}  // namespace intel::dcap::poe::gen
