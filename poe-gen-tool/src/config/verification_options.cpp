/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config/verification_options.h"

#include "config/provider_spec.h"

#include <stdexcept>
#include <utility>

namespace intel::dcap::poe::gen {

namespace {

constexpr std::chrono::seconds kDefaultScriptTimeout{10};

struct ProcessedVerificationOptions {
    std::optional<ProviderSpec> provider;
    std::optional<std::chrono::seconds> scriptTimeout;
    std::optional<std::vector<std::string>> passthroughEnv;
    std::optional<std::string> pcmTrustAnchor;
};

[[nodiscard]] ProcessedVerificationOptions process_verification_options(const VerifyDeviceIdsConfig& config) {
    ProcessedVerificationOptions options;

    if (config.trustedDeviceIdProvider.has_value()) {
        options.provider = parse_provider_spec(*config.trustedDeviceIdProvider);
    }

    if (config.script.timeoutSeconds.has_value()) {
        if (*config.script.timeoutSeconds <= 0) {
            throw std::invalid_argument("trusted device-ID provider timeout must be positive");
        }
        options.scriptTimeout =
            std::chrono::seconds{static_cast<std::chrono::seconds::rep>(*config.script.timeoutSeconds)};
    }

    for (const auto& name : config.script.passthroughEnv) {
        if (name.empty() || name.find('=') != std::string::npos || name.find('\0') != std::string::npos) {
            throw std::invalid_argument(
                "trusted device-ID provider passthrough environment names must not be empty or contain '=' or NUL");
        }
    }
    options.passthroughEnv = config.script.passthroughEnv;

    if (config.pcmTrustAnchor.has_value()) {
        if (config.pcmTrustAnchor->empty()) {
            throw std::invalid_argument("PCM trust anchor must not be empty");
        }
        options.pcmTrustAnchor = config.pcmTrustAnchor;
    }

    return options;
}

[[nodiscard]] ProcessedVerificationOptions process_verification_options(const VerificationCliOverrides& overrides) {
    ProcessedVerificationOptions options;

    if (overrides.provider.has_value()) {
        options.provider = parse_provider_spec(*overrides.provider);
    }

    if (overrides.timeoutSeconds.has_value()) {
        if (*overrides.timeoutSeconds <= 0) {
            throw std::invalid_argument("trusted device-ID provider timeout must be positive");
        }
        options.scriptTimeout = std::chrono::seconds{static_cast<std::chrono::seconds::rep>(*overrides.timeoutSeconds)};
    }

    if (overrides.pcmTrustAnchor.has_value()) {
        if (overrides.pcmTrustAnchor->empty()) {
            throw std::invalid_argument("PCM trust anchor must not be empty");
        }
        options.pcmTrustAnchor = overrides.pcmTrustAnchor;
    }

    return options;
}

[[nodiscard]] VerificationOptions merge_verification_options(const ProcessedVerificationOptions& configured,
                                                             const ProcessedVerificationOptions& overridden) {
    const auto& selected_provider = overridden.provider.has_value() ? overridden.provider : configured.provider;

    if (overridden.scriptTimeout.has_value() &&
        (!selected_provider.has_value() ||
         !std::holds_alternative<ScriptProviderSpec>(*selected_provider))) {
        throw std::invalid_argument("trusted device-ID provider timeout requires a script provider");
    }

    const auto timeout = overridden.scriptTimeout.has_value() ? overridden.scriptTimeout : configured.scriptTimeout;
    const auto passthrough_env =
        overridden.passthroughEnv.has_value() ? *overridden.passthroughEnv : configured.passthroughEnv;
    auto pcm_trust_anchor =
        overridden.pcmTrustAnchor.has_value() ? overridden.pcmTrustAnchor : configured.pcmTrustAnchor;

    if (!selected_provider.has_value()) {
        return VerificationOptions{std::nullopt, std::move(pcm_trust_anchor)};
    }

    if (const auto* file = std::get_if<FileProviderSpec>(&*selected_provider)) {
        return VerificationOptions{Provider{FileProvider{file->path}}, std::move(pcm_trust_anchor)};
    }

    const auto& script = std::get<ScriptProviderSpec>(*selected_provider);
    return VerificationOptions{Provider{ScriptProvider{script.executablePath, timeout.value_or(kDefaultScriptTimeout),
                                                       passthrough_env.value_or(std::vector<std::string>{})}},
                               std::move(pcm_trust_anchor)};
}

}  // namespace

VerificationOptions resolve_verification_options(const VerifyDeviceIdsConfig& config,
                                                 const VerificationCliOverrides& overrides) {
    const auto configured = process_verification_options(config);
    const auto overridden = process_verification_options(overrides);
    return merge_verification_options(configured, overridden);
}

}  // namespace intel::dcap::poe::gen
