/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <filesystem>
#include <string_view>
#include <variant>

namespace intel::dcap::poe::gen {

/// The path is retained exactly as supplied. Filesystem checks and path
/// resolution are deliberately left to the provider execution layer.
struct FileProviderSpec {
    std::filesystem::path path;
};

/// The executable path is retained exactly as supplied. Filesystem,
/// executable, privilege, and process checks are deliberately deferred.
struct ScriptProviderSpec {
    std::filesystem::path executablePath;
};

/// A configured provider after provider-scheme syntax has been validated.
using ProviderSpec = std::variant<FileProviderSpec, ScriptProviderSpec>;

/// Parse and validate a `file:` or `script:` provider specification.
///
/// The result owns the payload. The payload is not trimmed, normalized,
/// expanded, or checked against the filesystem. Throws std::invalid_argument
/// for a missing or unknown scheme, an empty payload, or a non-absolute script
/// path.
[[nodiscard]] ProviderSpec parse_provider_spec(std::string_view specification);

}  // namespace intel::dcap::poe::gen
