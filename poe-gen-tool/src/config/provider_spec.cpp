/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config/provider_spec.h"

#include <filesystem>
#include <stdexcept>
#include <string>
#include <utility>

namespace intel::dcap::poe::gen {

namespace {

[[nodiscard]] std::invalid_argument invalid_provider(std::string_view reason) {
    return std::invalid_argument("invalid trusted device-ID provider: " + std::string(reason));
}

}  // namespace

ProviderSpec parse_provider_spec(std::string_view specification) {
    const auto separator = specification.find(':');
    if (separator == std::string_view::npos || separator == 0) {
        throw invalid_provider("provider scheme is missing");
    }

    const auto scheme  = specification.substr(0, separator);
    const auto payload = specification.substr(separator + 1);

    if (scheme == "file") {
        if (payload.empty()) {
            throw invalid_provider("file path must not be empty");
        }

        return FileProviderSpec{std::filesystem::path(payload)};
    }

    if (scheme == "script") {
        if (payload.empty()) {
            throw invalid_provider("script path must not be empty");
        }

        auto path = std::filesystem::path(payload);
        if (!path.is_absolute()) {
            throw invalid_provider("script path must be absolute");
        }

        return ScriptProviderSpec{std::move(path)};
    }

    throw invalid_provider("unknown provider scheme '" + std::string(scheme) +
                           "'; supported schemes: file, script");
}

}  // namespace intel::dcap::poe::gen
