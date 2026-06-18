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
#include <string_view>

namespace intel::tools::poe::constants {

/// Default config file name looked up in the current working directory when
/// the user does not pass --config.
inline constexpr std::string_view kDefaultConfigFileName = "poe-gen-tool.yml";

/// Default output file name for `generate` when --out is not given. This is
/// the opaque ctx envelope {0: protected_bstr, 1: payload_bstr} consumed by
/// the downstream derive-tbs / cat-sig steps.
inline constexpr std::string_view kDefaultOutputFileName = "poe.ctx.cbor";

/// Number of seconds in a day, used to convert validity_days to a POSIX
/// timestamp delta.
inline constexpr int kSecondsPerDay = 86400;

/// Default validity period (in days) applied when `validity_days` is not set
/// in the config file.
inline constexpr int kDefaultValidityDays = 365;

/// Maximum accepted `validity_days` value. ~100 years is a sanity ceiling
/// that catches typoed huge values without preventing any legitimate use.
inline constexpr int kMaxValidityDays = 36500;

/// Maximum total DER size (in bytes) accepted for the x5chain bundle.
inline constexpr std::size_t kMaxX5ChainEncodedBytes = 10240;

static_assert(kDefaultValidityDays > 0 &&
                  kDefaultValidityDays <= kMaxValidityDays,
              "kDefaultValidityDays must be a valid validity_days value");

}  // namespace intel::tools::poe::constants
