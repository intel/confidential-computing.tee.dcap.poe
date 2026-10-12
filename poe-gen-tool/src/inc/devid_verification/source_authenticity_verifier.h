/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_codes.h"
#include "devid_verification/pcm_parser.h"

#include <chrono>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>

namespace intel::dcap::poe::gen {

struct SourceAuthenticityResult {
    std::string signing_cert_chain_pem;
    /// True only when the embedded chain was validated to the supplied external anchor.
    bool cert_chain_anchor_verified;
};

class SourceAuthenticityError final : public std::runtime_error {
public:
    SourceAuthenticityError(ExitCode exit_code, std::string diagnostic);

    [[nodiscard]] ExitCode exit_code() const noexcept { return exit_code_; }

private:
    ExitCode exit_code_;
};

/**
 * Validate and authenticate a PCM's non-empty leaf-first issuer certificate chain.
 *
 * Inline validation checks every adjacent issuer/subject/signature edge and does not
 * treat the terminal embedded certificate as a trust anchor. When `trust_anchor` is
 * supplied, the embedded chain is validated as a partial path to one certificate in
 * that external PEM bundle; otherwise the result remains explicitly unanchored.
 */
[[nodiscard]] SourceAuthenticityResult authenticate_pcm_source(const ParsedPcm& pcm,
                                                               const std::optional<std::filesystem::path>& trust_anchor,
                                                               std::chrono::system_clock::time_point time);

}  // namespace intel::dcap::poe::gen
