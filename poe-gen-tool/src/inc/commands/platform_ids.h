/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "id_types.h"

#include <cstddef>
#include <cstdint>
#include <string>

namespace intel::dcap::poe::gen {

// ─── Spec-derived constants ───────────────────────────────────────────────────

// Maximum allowed size of platform_identifiers.json (1 MiB is far above any
// legitimate input — the file produced by `extract` is < 1 KiB).
inline constexpr std::uintmax_t kMaxJsonInputBytes = 1024UL * 1024UL;

// Highest `syntaxVersion` of platform_identifiers.json understood by this
// build of `generate`. Newer minor versions are accepted with a warning;
// newer major versions are fatal (per README parsing guidance).
inline constexpr int kMaxSupportedSyntaxVersion = 1;

// ─── Types ────────────────────────────────────────────────────────────────────

struct PlatformIdentifiers {
    PlatformInstanceId piid;
};

// ─── Functions ────────────────────────────────────────────────────────────────

// Parse and validate platform_identifiers.json from the given path.
// Throws std::runtime_error on any parse / validation error.
PlatformIdentifiers parse_platform_identifiers(const std::string& path);

}  // namespace intel::dcap::poe::gen
