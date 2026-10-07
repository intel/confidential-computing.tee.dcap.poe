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

namespace intel::dcap::poe::gen::constants {

/// Default config file basename looked up next to the executable in a
/// portable install when neither --config nor $POE_GEN_TOOL_CONFIG is set.
inline constexpr std::string_view kDefaultConfigFileName = "poe-gen-tool.cfg";

/// Default output file name for `generate`.
inline constexpr std::string_view kDefaultOutputFileName = "poe.ctx.cbor";

/// Default TBS output file name for the `prepare` meta-command.
inline constexpr std::string_view kDefaultTbsFileName = "poe.tbs.cbor";
/// Default signed-CoRIM output file name for the `issue` meta-command.
inline constexpr std::string_view kDefaultSignedCorimFileName = "poe.signed.corim";

/// Number of seconds in a day.
inline constexpr int kSecondsPerDay = 86400;

/// Default endorsement lifetime (in days, ~P5Y) when neither --lifetime-days,
/// --not-after, nor a config value is given.
inline constexpr int kDefaultLifetimeDays = 1825;

/// ~100 years sanity ceiling for an endorsement lifetime in days.
inline constexpr int kMaxValidityDays = 36500;

/// Maximum total DER size (in bytes) accepted for the x5chain bundle.
inline constexpr std::size_t kMaxX5ChainEncodedBytes = 10240;

/// Maximum encoded identifiers JSON document size.
inline constexpr std::size_t kMaxIdentifiersJsonBytes = 1024U * 1024U;

/// Maximum trusted device-ID inventory file size, in bytes.
inline constexpr std::size_t kMaxDeviceIdInventoryBytes = 40U * 1024U * 1024U;

/// Outer CBOR tag wrapping the ctx envelope. ASCII "POEc" (big-endian).
inline constexpr std::uint64_t kPoeCtxTag = 1347372387;

/// Outer CBOR tag for the final signed CoRIM: standard COSE_Sign1_Tagged
/// (RFC 9052 section 2). Emitted by cat-sig/sign/issue and required by
/// poe-eval-lib's parser.
inline constexpr std::uint64_t kCoseSign1Tag = 18;

/// Current platform identifiers JSON syntax version.
inline constexpr int kIdentifiersSyntaxVersion = 1;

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
#error "POE_VERSION must be defined"
#endif
inline constexpr std::string_view kToolVersion = POE_VERSION;

static_assert(kDefaultLifetimeDays > 0 &&
                  kDefaultLifetimeDays <= kMaxValidityDays,
              "kDefaultLifetimeDays must be a valid lifetime-days value");

}  // namespace intel::dcap::poe::gen::constants
