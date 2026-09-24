/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include <sys/types.h>  // mode_t

namespace intel::dcap::poe::gen {

/**
 * Atomically write `bytes` to `out_path`.
 *
 * Implementation: open `out_path + ".tmp"` with O_CLOEXEC + mode 0600
 * (further tightened by umask), write through a single fd, fsync, close,
 * then rename(2) over the destination. This eliminates the close/reopen
 * TOCTOU window and guarantees that a partial write cannot leave a
 * truncated destination file for downstream consumers.
 *
 * On failure the .tmp file is cleaned up best-effort.
 *
 * Permissions:
 *   - If `force_mode` is set, the temp file is fchmod'd to exactly that mode
 *     (umask does not apply) before the rename, so the destination is never
 *     visible at a looser mode. Use this for secrets, e.g. 0600 for a private
 *     key, instead of a post-write chmod().
 *   - Else if `out_path` already exists, its mode is preserved (mirrored onto
 *     the temp file via fchmod before the rename).
 *   - Else the new file is created with mode 0600 (further restricted by the
 *     process umask). The file may contain pre-sign material so owner-only is
 *     the safe default.
 *   Ownership/group of an existing destination is not preserved.
 *
 * Throws std::runtime_error on any I/O error; the message contains the
 * failing operation name, the relevant path, and strerror(errno).
 */
void atomic_write_file(const std::string& out_path, const std::vector<uint8_t>& bytes,
                       std::optional<mode_t> force_mode = std::nullopt);

}  // namespace intel::dcap::poe::gen
