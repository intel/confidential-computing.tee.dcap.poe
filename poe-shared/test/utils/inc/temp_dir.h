/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <filesystem>

namespace intel::dcap::poe::test {

// RAII handle to a uniquely-named directory under the system temp directory. The
// directory is created (via mkdtemp(3), which atomically picks a collision-free name) on
// construction and removed recursively on destruction, so tests never need to hand-roll
// their own naming scheme or a TearDown() cleanup step.
//
// Movable, not copyable: only one TempDir may own a given directory at a time.
//
// Usage:
//   TempDir dir;
//   const auto file = dir / "config.yaml";  // dir.path() / "config.yaml"
class TempDir {
public:
    // Creates a new uniquely-named directory. Throws std::runtime_error (naming errno) if
    // the directory cannot be created.
    TempDir();
    ~TempDir();

    TempDir(const TempDir&)            = delete;
    TempDir& operator=(const TempDir&) = delete;

    TempDir(TempDir&& other) noexcept;
    TempDir& operator=(TempDir&& other) noexcept;

    // The absolute path of the created directory.
    [[nodiscard]] const std::filesystem::path& path() const noexcept { return path_; }

    // Convenience for building a child path, e.g. `dir / "config.yaml"`.
    [[nodiscard]] std::filesystem::path operator/(const std::filesystem::path& child) const { return path_ / child; }

private:
    std::filesystem::path path_;
};

}  // namespace intel::dcap::poe::test
