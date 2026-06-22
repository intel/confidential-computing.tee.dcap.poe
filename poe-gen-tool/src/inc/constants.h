/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

/** File: constants.h
 *
 * Description: Compile-time constants shared across the poe-gen-tool sources.
 *
 */

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace intel::tools::poe::constants {

/// Default config file name looked up in the current working directory when
/// the user does not pass --config.
inline constexpr std::string_view kDefaultConfigFileName = "poe-gen-tool.yml";

/// Default output file name for `generate`.
inline constexpr std::string_view kDefaultOutputFileName = "poe.ctx.cbor";

/// Number of seconds in a day.
inline constexpr int kSecondsPerDay = 86400;

/// Default validity period (in days) when `validity_days` is not set.
inline constexpr int kDefaultValidityDays = 365;

/// ~100 years sanity ceiling for `validity_days`.
inline constexpr int kMaxValidityDays = 36500;

/// Maximum total DER size (in bytes) accepted for the x5chain bundle.
inline constexpr std::size_t kMaxX5ChainEncodedBytes = 10240;

/// Outer CBOR tag wrapping the ctx envelope. ASCII "POEc" (big-endian).
inline constexpr std::uint64_t kPoeCtxTag = 1347372387;

/// Current ctx envelope schema version.
inline constexpr std::uint64_t kCtxSyntaxVersion = 1;

/// poe-ctx-map integer labels.
inline constexpr std::uint64_t kCtxKeySyntaxVersion = 1;
inline constexpr std::uint64_t kCtxKeyToolVersion   = 2;
inline constexpr std::uint64_t kCtxKeyPayload       = 3;
inline constexpr std::uint64_t kCtxKeyProtected     = 4;
inline constexpr std::uint64_t kCtxKeyX5Chain       = 5;
inline constexpr std::uint64_t kCtxKeyNotes         = 6;

/// Sentinel string for x5chain key when the chain is resolved at sign time.
inline constexpr std::string_view kX5ChainDeferredMarker = "x5chain-deferred";

/// Tool version string baked in at build time (CMake POE_VERSION).
#ifndef POE_VERSION
#define POE_VERSION "9.9.9.9-dev"
#endif
inline constexpr std::string_view kToolVersion = POE_VERSION;

static_assert(kDefaultValidityDays > 0 &&
                  kDefaultValidityDays <= kMaxValidityDays,
              "kDefaultValidityDays must be a valid validity_days value");

}  // namespace intel::tools::poe::constants
