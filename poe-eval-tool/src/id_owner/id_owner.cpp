/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/id_owner.h"

#include "format.h"
#include "id_owner/config.h"
#include "poe_corim_parser.h"
#include "id_owner/output.h"
#include "exit_code.h"
#include "file_utils.h"
#include "id_owner/trust_verifier.h"
#include "quote_parser/quote_parser.h"
#include "utils.h"
#include "rfc3339.h"
#include "openssl_utils.h"

#include "logging.h"

#include "id_owner/kid_check.h"

#include <openssl/bio.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

#include <nlohmann/json.hpp>

#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <span>
#include <unistd.h>

namespace intel::dcap::poe::eval {

namespace {

constexpr const char* SUPPRESS_TRUST_VERIFICATION_WARNINGS_ENV = "POE_NO_TRUST_VERIFICATION_WARNINGS";
constexpr const char* SUPPRESS_BACKWARD_COMPAT_WARNINGS_ENV    = "POE_NO_BACKWARD_COMPAT_WARNINGS";

// Emits `msg` (with a "disable this warning via env var" suffix appended) via poe_warn, unless
// POE_NO_TRUST_VERIFICATION_WARNINGS=1 is set, in which case logging is skipped entirely.
void verification_warning(std::string_view msg) {
    const char* env_value = std::getenv(SUPPRESS_TRUST_VERIFICATION_WARNINGS_ENV);
    if (env_value != nullptr && std::string_view(env_value) == "1") {
        return;
    }
    poe_warn("{} To disable this warning, set the {}=1 environment variable.", msg,
             SUPPRESS_TRUST_VERIFICATION_WARNINGS_ENV);
}

void warn_about_legacy_profile_encoding(const std::vector<std::byte>& poe_bytes) {
    const char* env_value = std::getenv(SUPPRESS_BACKWARD_COMPAT_WARNINGS_ENV);
    if (env_value != nullptr && std::string_view(env_value) == "1") {
        return;
    }

    eval_lib::CorimData corim_data;
    eval_lib::CorimParser corim_parser;
    try {
        if (corim_parser.parse(std::span{poe_bytes}, corim_data) != PoeStatus::OK ||
            !corim_data.legacyProfileEncoding) {
            return;
        }
    } catch (...) {
        // This warning probe must not change the verifier's handling of its input.
        return;
    }

    poe_warn("The legacy untagged CoRIM profile encoding is nonconforming and is accepted only as a temporary "
             "compatibility measure; use CBOR tag 32 (URI) instead. Set {}=1 to suppress this warning; support for "
             "the legacy encoding will be removed in a future version.",
             SUPPRESS_BACKWARD_COMPAT_WARNINGS_ENV);
}

// Carries the ToolStatus (and, when relevant, extra JSON fields) needed to emit a failure,
// letting run_id_owner remain the only place that knows about is_json / output formatting.
struct IdOwnerError : std::runtime_error {
    ToolStatus status;
    std::optional<nlohmann::json> extraFields;

    IdOwnerError(ToolStatus stat, const std::string& msg, std::optional<nlohmann::json> extra_fields = std::nullopt)
        : std::runtime_error(msg), status(stat), extraFields(std::move(extra_fields)) {}
};

struct PiidDebug {
    std::string corimPlatformInstanceId = "UNKNOWN";
    std::string quotePlatformInstanceId = "UNKNOWN";
};

[[nodiscard]] PiidDebug collect_piid_debug(const std::vector<std::byte>& poe_bytes,
                                           const std::vector<std::byte>& quote_bytes) {
    PiidDebug debug;

    try {
        shared::Quote q               = shared::parse_quote(quote_bytes);
        debug.quotePlatformInstanceId = q.platformInstanceId;
    } catch (const std::exception& e) {
        poe_debug("collect_piid_debug: failed to parse quote: {}", e.what());
    }

    eval_lib::CorimParser cp;
    eval_lib::CorimData cd;
    if (cp.parse(std::span<const std::byte>(poe_bytes.data(), poe_bytes.size()), cd) == PoeStatus::OK) {
        debug.corimPlatformInstanceId = cd.platformInstanceId;
    }

    return debug;
}

[[nodiscard]] std::optional<std::string> extract_leaf_cn_from_pem_chain(const std::string& signing_cert_chain_pem) {
    shared::BIOPtr bio(BIO_new_mem_buf(signing_cert_chain_pem.data(), static_cast<int>(signing_cert_chain_pem.size())));
    if (!bio) {
        throw std::runtime_error("Failed to create memory BIO for signing certificate chain");
    }

    shared::X509Ptr leaf = shared::read_x509_pem(bio.get());
    if (!leaf) {
        throw std::runtime_error("Failed to parse leaf certificate from signing certificate chain");
    }

    return shared::extract_x509_name_field(X509_get_subject_name(leaf.get()), NID_commonName);
}

// The POE Verifier MUST refuse a POE whose leaf signing-cert CN begins with "[DEBUG]"
void refuse_debug_signed_poe(const PoeOutput& output) {
    const std::optional<std::string> leaf_cn = extract_leaf_cn_from_pem_chain(output.signingCertChainPem);

    if (leaf_cn.has_value() && leaf_cn->starts_with("[DEBUG]")) {
        throw IdOwnerError(ToolStatus::kErrorDebugSignerRefused,
                           status_description(ToolStatus::kErrorDebugSignerRefused),
                           nlohmann::json{{"leafCN", *leaf_cn}});
    }
}

void verify_platform_owner(const std::vector<std::byte>& poe_bytes, const std::vector<std::byte>& quote_bytes,
                           PoeOutput& output) {
    const PoeInput input{
        .signedCorim = {poe_bytes.data(), poe_bytes.size()},
        .quote       = {quote_bytes.data(), quote_bytes.size()},
    };

    poe_debug("run_id_owner: invoking IdentifyPlatformOwner...");
    const auto status = IdentifyPlatformOwner(input, output);

    if (status != PoeStatus::OK) {
        const auto tool_status = to_tool_status(status);
        std::string err_msg    = status_description(tool_status);

        std::optional<nlohmann::json> extra_fields = std::nullopt;
        if (tool_status == ToolStatus::kErrorPiidMismatch) {
            const auto piid_debug = collect_piid_debug(poe_bytes, quote_bytes);
            extra_fields          = nlohmann::json{{"corimPlatformInstanceId", piid_debug.corimPlatformInstanceId},
                                                   {"quotePlatformInstanceId", piid_debug.quotePlatformInstanceId}};
        }

        throw IdOwnerError(tool_status, err_msg, extra_fields);
    }
}

// Resolves the effective config for this run: config path (explicit CLI arg > POE_EVAL_TOOL_CONFIG
// env var > compiled-in default), loads it if present, merges in the trust anchor (CLI arg overrides
// config), applies cfg.verbosity unless the CLI already set verbosity explicitly, and validates the
// --no-chain-out precondition against the resolved trust anchor.
[[nodiscard]] IdOwnerConfig resolve_effective_config(const std::optional<std::string>& config,
                                                     const std::optional<std::string>& poe_trust_anchor,
                                                     bool no_chain_out, bool cli_verbosity_explicit) {
    IdOwnerConfig cfg;

    const bool has_explicit_config = config.has_value();
    std::string config_path        = has_explicit_config ? *config : resolve_config_path();
    poe_debug("run_id_owner: resolved config_path='{}'", config_path);

    std::error_code ec;
    if (has_explicit_config && !std::filesystem::exists(config_path, ec)) {
        throw IdOwnerError(ToolStatus::kErrorInvalidArgument, "Explicit configuration file not found: " + config_path);
    }

    if (!config_path.empty()) {
        try {
            cfg = load_id_owner_config(config_path);
        } catch (const std::exception& e) {
            throw IdOwnerError(ToolStatus::kErrorInvalidArgument,
                               shared::format("Invalid configuration file: {}", e.what()));
        }

        // CLI verbosity flag takes precedence over the config file, only apply cfg.verbosity when
        // the user did not pass -v/--verbose explicitly.
        if (!cli_verbosity_explicit) {
            shared::set_verbosity_level(cfg.verbosity);
        }
    }

    if (poe_trust_anchor.has_value()) {
        cfg.trustAnchor = *poe_trust_anchor;
    }

    if (no_chain_out && !cfg.trustAnchor.has_value()) {
        throw IdOwnerError(ToolStatus::kErrorInvalidArgument,
                           "--no-chain-out is only valid when a trust anchor is supplied.");
    }

    return cfg;
}

void read_input_files(const std::string& poe, const std::string& reference_quote, std::vector<std::byte>& poe_bytes,
                      std::vector<std::byte>& quote_bytes) {
    try {
        poe_bytes   = shared::read_file(poe, shared::NO_FILE_SIZE_LIMIT, /*not_empty=*/true);
        quote_bytes = shared::read_file(reference_quote, shared::NO_FILE_SIZE_LIMIT, /*not_empty=*/true);

        poe_debug("run_id_owner: successfully read poe ({} bytes) and quote ({} bytes)", poe_bytes.size(),
                  quote_bytes.size());
    } catch (const std::exception& file_ex) {
        throw IdOwnerError(ToolStatus::kErrorInvalidArgument, std::string("File access error: ") + file_ex.what());
    }
}

// Resolves the verification timestamp (defaults to "now" when no --verification-timestamp is
// supplied), anchors the signing cert chain against the trust anchor (if supplied), and checks
// that the verification timestamp falls within the POE's effective validity window.
// Returns the resolved verification timestamp.
std::chrono::system_clock::time_point
verify_and_check_timestamp(const PoeOutput& output, const std::optional<std::string>& trust_anchor,
                           const std::optional<std::string>& verification_timestamp) {
    std::chrono::system_clock::time_point verification_timestamp_tp = std::chrono::system_clock::now();
    if (verification_timestamp.has_value()) {
        try {
            verification_timestamp_tp = shared::parse_rfc3339(*verification_timestamp);
        } catch (const std::exception&) {
            throw IdOwnerError(ToolStatus::kErrorInvalidArgument, "Malformed verification timestamp");
        }
    }

    if (trust_anchor.has_value()) {
        std::time_t v_time = std::chrono::system_clock::to_time_t(verification_timestamp_tp);
        try {
            verify_trust_anchor(output.signingCertChainPem, *trust_anchor, v_time);
            poe_info("Certificate chain successfully anchored in {}", *trust_anchor);
            verification_warning("The certificate chain was validated without checking certificate revocation "
                                 "status. For complete trust verification, use the standalone X.509 toolset to "
                                 "verify the chain.");
        } catch (const std::exception& e) {
            throw IdOwnerError(ToolStatus::kErrorPoeCertChainNotAnchored,
                               std::string("Certificate chain not anchored: ") + e.what());
        }
    } else {
        verification_warning("cert chain not anchored. Supply --poe-trust-anchor or anchor externally.");
    }

    if (verification_timestamp_tp < output.effectiveNotBefore ||
        verification_timestamp_tp >= output.effectiveNotAfter) {
        const nlohmann::json extra_fields = {
            {"effectiveNotBefore", shared::format_rfc3339(output.effectiveNotBefore)},
            {"effectiveNotAfter", shared::format_rfc3339(output.effectiveNotAfter)},
            {"verificationTimestamp", shared::format_rfc3339(verification_timestamp_tp)}};
        throw IdOwnerError(ToolStatus::kErrorPoeNotValidAtTimestamp, "POE not valid at verification timestamp",
                           extra_fields);
    }

    return verification_timestamp_tp;
}

void write_cert_out(const std::string& cert_out, const PoeOutput& output) {
    try {
        shared::write_file(cert_out, output.signingCertChainPem);
    } catch (const std::exception& file_ex) {
        throw IdOwnerError(ToolStatus::kErrorOutputWriteFailed,
                           "Failed to write certificate output file: " + cert_out + ": " + file_ex.what());
    }
    poe_info("Signing certificate chain written to {}", cert_out);
}

}  // namespace

[[nodiscard]] ExitCode run_id_owner(const std::string& poe, const std::string& reference_quote,
                                    const std::optional<std::string>& poe_trust_anchor,
                                    const std::optional<std::string>& verification_timestamp,
                                    const std::optional<std::string>& cert_out, bool no_chain_out, bool json,
                                    const std::optional<std::string>& config, bool no_check_kid,
                                    bool cli_verbosity_explicit) {
    poe_debug("Starting verification. poe='{}', quote='{}'", poe, reference_quote);

    try {
        const IdOwnerConfig cfg =
            resolve_effective_config(config, poe_trust_anchor, no_chain_out, cli_verbosity_explicit);

        ColorScheme colors(cfg.ansiColour, isatty(fileno(stdout)) != 0);

        std::vector<std::byte> poe_bytes;
        std::vector<std::byte> quote_bytes;
        read_input_files(poe, reference_quote, poe_bytes, quote_bytes);

        PoeOutput output{};
        verify_platform_owner(poe_bytes, quote_bytes, output);
        warn_about_legacy_profile_encoding(poe_bytes);

        poe_debug("run_id_owner: IdentifyPlatformOwner succeeded. Owner={}, Signer={}, PIID={}", output.ownerName,
                  output.signerName, output.platformInstanceId);

        refuse_debug_signed_poe(output);

        if (!no_check_kid) {
            try {
                const KidCheckResult kid_result = perform_kid_check(poe_bytes);
                if (!kid_result.matched) {
                    std::string hex_kid        = shared::bytes_to_hex(std::as_bytes(std::span(kid_result.kid)));
                    std::string hex_thumbprint = shared::bytes_to_hex(std::as_bytes(std::span(kid_result.thumbprint)));
                    poe_warn("kid mismatch: the key identifier in the CoRIM protected header ({}) does not match "
                             "the SHA-384 COSE Key Thumbprint of the signing public key ({}).",
                             hex_kid, hex_thumbprint);
                }
            } catch (const std::exception& e) {
                poe_error("Failed to perform kid cross-check: {}", e.what());
            }
        }

        const std::chrono::system_clock::time_point verification_timestamp_tp =
            verify_and_check_timestamp(output, cfg.trustAnchor, verification_timestamp);

        if (cert_out.has_value()) {
            write_cert_out(*cert_out, output);
        }

        return emit_success(json, output, verification_timestamp_tp, cfg.trustAnchor.has_value(), no_chain_out, colors);
    } catch (const IdOwnerError& e) {
        return emit_failure(json, e.status, e.what(), e.extraFields);
    } catch (const std::exception& e) {
        return emit_failure(json, ToolStatus::kErrorInternal, e.what(), std::nullopt);
    } catch (...) {
        return emit_failure(json, ToolStatus::kErrorInternal, "Unknown internal error", std::nullopt);
    }
}

}  // namespace intel::dcap::poe::eval
