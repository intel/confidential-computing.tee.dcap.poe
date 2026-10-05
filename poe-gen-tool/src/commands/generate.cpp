/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/generate.h"

#include "atomic_file.h"
#include "cbor_helpers.h"
#include "cert_chain.h"
#include "constants.h"
#include "commands/corim_builder.h"
#include "error_io.h"
#include "file_utils.h"
#include "platform_identifiers/parser.h"
#include "key_loader.h"
#include "config/poe_config.h"
#include "rfc3339.h"

#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace intel::dcap::poe::gen {

namespace shared = intel::dcap::poe::shared;

namespace {

constexpr std::string_view kDebugCnPrefix = "[DEBUG] ";
constexpr std::string_view kPiidToken     = "{PIID}";

std::string replace_piid_token(std::string_view in, std::string_view piid_hex) {
    std::string out;
    out.reserve(in.size());
    std::size_t i = 0;
    while (i < in.size()) {
        if (in.compare(i, kPiidToken.size(), kPiidToken) == 0) {
            out.append(piid_hex);
            i += kPiidToken.size();
        } else {
            out.push_back(in[i++]);
        }
    }
    return out;
}

bool looks_like_absolute_uri(std::string_view uri) {
    const auto colon = uri.find(':');
    if (colon == std::string_view::npos || colon == 0 || colon + 1 == uri.size()) {
        return false;
    }
    if (!std::isalpha(static_cast<unsigned char>(uri[0]))) return false;
    for (std::size_t i = 1; i < colon; ++i) {
        const unsigned char c = static_cast<unsigned char>(uri[i]);
        if (!std::isalnum(c) && c != '+' && c != '-' && c != '.') return false;
    }
    for (const char ch : uri) {
        const unsigned char c = static_cast<unsigned char>(ch);
        if (c <= 0x20 || c == 0x7F) return false;
    }
    return true;
}

std::string default_out_path_from_input(const std::string& input_file) {
    std::filesystem::path p(input_file);
    p.replace_extension();
    p += ".ctx.cbor";
    return p.string();
}

void warn_if_debug_leaf_cn(const std::optional<std::string>& leaf_cn) {
    if (!leaf_cn.has_value()) return;
    std::string_view cn{*leaf_cn};
    if (cn.substr(0, kDebugCnPrefix.size()) == kDebugCnPrefix) {
        std::cerr << "[WARN] Signing with a [DEBUG] identity (leaf CN: "
                  << *leaf_cn
                  << "); the resulting POE is not suitable for production "
                     "use.\n";
    }
}

std::optional<KeyId> resolve_explicit_kid(std::string_view config_kid, std::string_view param_kid) {
    if (!param_kid.empty()) {
        return KeyId::parse(param_kid);
    }

    if (config_kid.empty() || config_kid == "auto") {
        return std::nullopt;
    }

    return KeyId::parse(config_kid);
}

std::span<const uint8_t> as_uint8_span(std::span<const std::byte> bytes) {
    return {reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size()};
}

}  // namespace

ExitCode run_generate(const GenerateParams& params) {
    using cbor_helpers::CborItem;
    using cbor_helpers::cbor_bstr;
    using cbor_helpers::cbor_map;
    using cbor_helpers::cbor_tag;
    using cbor_helpers::cbor_tstr;
    using cbor_helpers::cbor_u;
    using cbor_helpers::map_add;
    using cbor_helpers::serialize;

    // std::time_t -> RFC 3339 string, via the shared parser/formatter.
    const auto to_rfc3339 = [](std::time_t t) {
        return shared::format_rfc3339(std::chrono::system_clock::from_time_t(t));
    };


    // Distinguish an explicit --config from the resolved default so that
    // a typoed user-supplied path produces a clear diagnostic instead of
    // silently falling back to defaults. When no path resolves, the built-in
    // defaults apply and no file is loaded.
    const bool config_explicit = !params.configFile.empty();
    const std::string config_path =
        config_explicit ? params.configFile : resolve_config_path();
    if (config_explicit && !std::filesystem::exists(config_path)) {
        std::cerr << "[ERROR]: --config file '" << config_path
                  << "' does not exist\n";
        return ExitCode::Input;
    }
    PoeConfig cfg;
    if (!config_path.empty()) {
        try {
            cfg = load_poe_config(config_path);
        } catch (const std::exception& e) {
            std::cerr << "[ERROR]: Failed to load config: " << e.what() << '\n';
            return ExitCode::Input;
        }
    }

    // (a) signing identity sources: --x5chain XOR --pubkey
    if (!params.x5chainFile.empty() && !params.pubkeyFile.empty()) {
        std::cerr << "[ERROR]: --x5chain and --pubkey are mutually exclusive\n";
        return ExitCode::Input;
    }

    // (b) endorsement end: --not-after XOR --lifetime-days
    if (!params.notAfter.empty() && params.lifetimeDaysSet) {
        std::cerr << "[ERROR]: --not-after and --lifetime-days are mutually "
                     "exclusive at the same precedence tier\n";
        return ExitCode::Input;
    }

    // (c) config-side XOR for identity sources mirrors (a).
    if (cfg.signer.x5chain.has_value() && cfg.signer.pubkey.has_value() &&
        params.x5chainFile.empty() && params.pubkeyFile.empty()) {
        std::cerr << "[ERROR]: config sets both signer.x5chain and "
                     "signer.pubkey; these are mutually exclusive\n";
        return ExitCode::Input;
    }

    std::string signer_name = params.signerName.empty()
        ? cfg.signer.name.value_or(std::string{}) : params.signerName;
    std::string owner_name  = params.ownerName.empty()
        ? cfg.endorsement.ownerName.value_or(std::string{}) : params.ownerName;

    std::optional<KeyId> explicit_kid;
    try {
        explicit_kid = resolve_explicit_kid(cfg.signer.kid, params.kid);
    } catch (const std::invalid_argument& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    std::string refresh_uri = params.refreshUri.empty()
        ? cfg.endorsement.refreshUri.value_or(std::string{})
        : params.refreshUri;

    // Signer identity sources follow strict CLI > config precedence. The
    // x5chain and pubkey sources form a single identity tier, so when the CLI
    // supplies either of them it fully overrides the config identity (both
    // fields) instead of mixing a CLI source with the other source from config.
    const bool cli_supplies_identity =
        !params.x5chainFile.empty() || !params.pubkeyFile.empty();
    const std::string x5chain_path = cli_supplies_identity
        ? params.x5chainFile
        : cfg.signer.x5chain.value_or(std::string{});
    const std::string pubkey_path = cli_supplies_identity
        ? params.pubkeyFile
        : cfg.signer.pubkey.value_or(std::string{});

    if (!x5chain_path.empty() && !pubkey_path.empty()) {
        std::cerr << "[ERROR]: a signing chain and a bare public key are both "
                     "resolved (one from CLI / config); these are mutually "
                     "exclusive — pick exactly one\n";
        return ExitCode::Input;
    }

    CertChain chain;
    std::vector<uint8_t> chain_leaf_kid;
    std::optional<std::string> leaf_cn;
    std::optional<ChainValidityWindow> chain_window;
    if (!x5chain_path.empty()) {
        try {
            chain = load_cert_chain_pem(x5chain_path);
            assert_leaf_supports_es384(chain, x5chain_path);
            if (params.stripSelfSignedRoot) {
                strip_self_signed_root(chain, x5chain_path);
            }
            assert_x5chain_size_within_cap(chain, x5chain_path);
            chain_leaf_kid = compute_kid_from_cert_der(chain.der.front(),
                                                       x5chain_path);
            leaf_cn      = extract_leaf_common_name(chain, x5chain_path);
            chain_window = compute_chain_validity_window(chain, x5chain_path);
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return ExitCode::Input;
        }
        warn_if_debug_leaf_cn(leaf_cn);
        if (signer_name.empty() && leaf_cn.has_value()) {
            signer_name = *leaf_cn;
        }
    }
    if (owner_name.empty() && !signer_name.empty()) {
        owner_name = signer_name;
    }

    std::optional<KeyId> selected_kid;
    enum class KidSource { kExplicit, kDerivedFromPubkey, kDerivedFromChain };
    KidSource kid_source = KidSource::kExplicit;

    auto accept_or_validate_kid =
        [&](std::span<const uint8_t> derived_kid_bytes,
            std::string_view source_path,
            const char* subject_label,
            KidSource derived_source) -> std::optional<ExitCode> {

        std::optional<KeyId> derived_kid;
        try {
            derived_kid = KeyId::from_bytes(std::as_bytes(derived_kid_bytes));
        } catch (const std::invalid_argument& e) {
            return report_error(e.what(), ExitCode::Input);
        }

        if (!explicit_kid.has_value()) {
            selected_kid = std::move(*derived_kid);
            kid_source = derived_source;
            return std::nullopt;
        }

        if (!params.noCheckKid && explicit_kid != derived_kid) {
            std::cerr << "[WARN] --kid does not match the "
                         "COSE Key Thumbprint of";
            if (*subject_label) std::cerr << ' ' << subject_label;
            std::cerr << " '" << source_path
                      << "'; using the supplied --kid as-is (pass "
                         "--no-check-kid to silence)\n";
        }

        selected_kid = std::move(*explicit_kid);
        return std::nullopt;
    };

    if (!pubkey_path.empty()) {
        DerivedSignerInfo derived;
        try {
            derived = derive_signer_info_from_pem(pubkey_path);
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return ExitCode::Input;
        }
        if (auto rc = accept_or_validate_kid(
                derived.kid, pubkey_path, "",
                KidSource::kDerivedFromPubkey)) {
            return *rc;
        }
    } else if (!chain_leaf_kid.empty()) {
        if (auto rc = accept_or_validate_kid(
                chain_leaf_kid, x5chain_path, "leaf certificate in",
                KidSource::kDerivedFromChain)) {
            return *rc;
        }
    } else {
        if (!explicit_kid.has_value() || signer_name.empty() || owner_name.empty()) {
            std::cerr << "[ERROR]: neither --x5chain nor --pubkey supplied; "
                         "the identity-only path requires --kid, "
                         "--signer-name AND --owner-name to all be set "
                         "(directly or via config)\n";
            return ExitCode::Input;
        }
        selected_kid = std::move(*explicit_kid);
    }

    if (signer_name.empty()) {
        std::cerr << "[ERROR]: signer-name is required; set 'signer.name' in "
                     "the config, pass --signer-name, or supply --x5chain with "
                     "a CN in the leaf subject\n";
        return ExitCode::Input;
    }
    if (owner_name.empty()) {
        std::cerr << "[ERROR]: owner-name is required; set "
                     "'endorsement.owner-name' in the config or pass "
                     "--owner-name\n";
        return ExitCode::Input;
    }

    std::vector<std::byte> identifiers_bytes;
    try {
        identifiers_bytes = shared::read_file<std::vector<std::byte>>(
            params.inputFile, constants::kMaxIdentifiersJsonBytes, /*not_empty=*/true);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    std::optional<PlatformIdentifiers> parsed_identifiers;
    try {
        parsed_identifiers = parse_identifiers(identifiers_bytes);
    } catch (const IdentifiersParseError& e) {
        return report_error(e.what(), ExitCode::Input);
    }
    const auto& piid = parsed_identifiers->piid();

    std::time_t issue_ts = 0;
    std::time_t exp_ts   = 0;
    try {
        const std::string not_before = !params.notBefore.empty()
            ? params.notBefore
            : cfg.endorsement.notBefore.value_or(std::string{});
        issue_ts = not_before.empty()
            ? std::time(nullptr)
            : std::chrono::system_clock::to_time_t(shared::parse_rfc3339(not_before));

        auto from_lifetime = [&](int days, const char* source) -> ExitCode {
            if (days <= 0 || days > constants::kMaxValidityDays) {
                return report_error(
                    std::string(source) + " must be in range 1.." +
                        std::to_string(constants::kMaxValidityDays),
                    ExitCode::Input);
            }
            exp_ts = issue_ts +
                     static_cast<std::time_t>(days) * constants::kSecondsPerDay;
            return ExitCode::Success;
        };

        if (!params.notAfter.empty()) {
            exp_ts = std::chrono::system_clock::to_time_t(shared::parse_rfc3339(params.notAfter));
        } else if (params.lifetimeDaysSet) {
            if (auto rc = from_lifetime(params.lifetimeDays, "--lifetime-days");
                rc != ExitCode::Success) {
                return rc;
            }
        } else if (cfg.endorsement.notAfter.has_value()) {
            exp_ts = std::chrono::system_clock::to_time_t(shared::parse_rfc3339(*cfg.endorsement.notAfter));
        } else if (cfg.endorsement.lifetimeDays.has_value()) {
            if (auto rc = from_lifetime(*cfg.endorsement.lifetimeDays,
                                        "endorsement.lifetime-days");
                rc != ExitCode::Success) {
                return rc;
            }
        } else {
            exp_ts = issue_ts +
                     static_cast<std::time_t>(constants::kDefaultLifetimeDays) *
                         constants::kSecondsPerDay;
        }
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }
    if (exp_ts <= issue_ts) {
        std::cerr << "[ERROR]: endorsement notAfter (" << exp_ts
                  << ") must be strictly greater than notBefore ("
                  << issue_ts << ")\n";
        return ExitCode::Input;
    }

    if (chain_window.has_value()) {
        const bool disjoint =
            (issue_ts > chain_window->notAfter) ||
            (exp_ts   < chain_window->notBefore);
        if (disjoint) {
            std::cerr << "[ERROR]: rim-validity (["
                      << to_rfc3339(issue_ts) << ", " << to_rfc3339(exp_ts)
                      << "]) is entirely disjoint from chain-validity (["
                      << to_rfc3339(chain_window->notBefore) << ", "
                      << to_rfc3339(chain_window->notAfter)
                      << "]); the resulting POE would never verify\n";
            return ExitCode::Input;
        }
        const bool exceeds_past_end =
            exp_ts > chain_window->notAfter;
        const bool starts_before_chain =
            issue_ts < chain_window->notBefore;
        if (exceeds_past_end || starts_before_chain) {
            if (!params.allowValidityExceedsChain) {
                std::cerr << "[ERROR]: rim-validity extends past chain-validity"
                             " and --allow-validity-exceeds-chain=no is set\n";
                if (exceeds_past_end) {
                    std::cerr << "        notAfter " << to_rfc3339(exp_ts)
                              << " > chain notAfter "
                              << to_rfc3339(chain_window->notAfter)
                              << " (limiting cert: "
                              << chain_window->limitingNotAfterSubject << ")\n";
                }
                if (starts_before_chain) {
                    std::cerr << "        notBefore " << to_rfc3339(issue_ts)
                              << " < chain notBefore "
                              << to_rfc3339(chain_window->notBefore)
                              << " (limiting cert: "
                              << chain_window->limitingNotBeforeSubject << ")\n";
                }
                return ExitCode::Input;
            }
            if (exceeds_past_end) {
                const auto days = (exp_ts - chain_window->notAfter) /
                                  constants::kSecondsPerDay;
                std::cerr << "[WARN] rim-validity extends " << days
                          << " day(s) past chain notAfter (limiting cert: "
                          << chain_window->limitingNotAfterSubject
                          << "); verifiers will reject the POE once that "
                             "cert expires.\n";
            }
            if (starts_before_chain) {
                const auto days = (chain_window->notBefore - issue_ts) /
                                  constants::kSecondsPerDay;
                std::cerr << "[WARN] rim-validity starts " << days
                          << " day(s) before chain notBefore (limiting cert: "
                          << chain_window->limitingNotBeforeSubject
                          << "); verifiers will reject the POE until that "
                             "cert becomes valid.\n";
            }
        }
    }

    if (!refresh_uri.empty()) {
        refresh_uri = replace_piid_token(refresh_uri, piid.text());
        if (!looks_like_absolute_uri(refresh_uri)) {
            std::cerr << "[ERROR]: --refresh-uri is not a syntactically valid "
                         "absolute URI (post {PIID} substitution): '"
                      << refresh_uri << "'\n";
            return ExitCode::Input;
        }
    }

    std::vector<uint8_t> ctx_bytes;
    try {
        auto prot_bytes = serialize(
            build_protected_header_map(as_uint8_span(selected_kid->bytes()), signer_name, refresh_uri));
        auto payload_bytes = serialize(
            build_tagged_corim(issue_ts, exp_ts, as_uint8_span(piid.bytes()), owner_name));

        const std::size_t map_size = 5;
        CborItem ctx_map = cbor_map(map_size);
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeySyntaxVersion),
                cbor_u(constants::kCtxSyntaxVersion));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyToolVersion),
                cbor_tstr(constants::kToolVersion));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyPayload),
                cbor_bstr(payload_bytes));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyProtected),
                cbor_bstr(prot_bytes));
        if (chain.der.size() == 1) {
            // RFC 9360: a chain of exactly one cert (the leaf) is encoded as
            // a bare bstr, not a single-element array.
            map_add(ctx_map.get(), cbor_u(constants::kCtxKeyX5Chain),
                    cbor_bstr(chain.der.front()));
        } else if (!chain.der.empty()) {
            CborItem chain_arr = cbor_helpers::cbor_arr(chain.der.size());
            for (const auto& der : chain.der) {
                cbor_helpers::arr_push(chain_arr.get(), cbor_bstr(der));
            }
            map_add(ctx_map.get(), cbor_u(constants::kCtxKeyX5Chain),
                    std::move(chain_arr));
        } else {
            map_add(ctx_map.get(), cbor_u(constants::kCtxKeyX5Chain),
                    cbor_tstr(constants::kX5ChainDeferredMarker));
        }

        ctx_bytes = serialize(cbor_tag(constants::kPoeCtxTag,
                                       std::move(ctx_map)));
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: CBOR build failed: " << e.what() << '\n';
        return ExitCode::Internal;
    }

    const std::string out_path = params.outFile.empty()
        ? default_out_path_from_input(params.inputFile)
        : params.outFile;
    try {
        atomic_write_file(out_path, ctx_bytes);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Operational);
    }

    const char* kid_src_label =
        kid_source == KidSource::kExplicit          ? "explicit" :
        kid_source == KidSource::kDerivedFromPubkey ? "derived (--pubkey)" :
                                                      "derived (--x5chain leaf)";
    std::cerr
        << "[OK] generate: wrote " << ctx_bytes.size() << " bytes to "
        << out_path << '\n'
        << "     signer-name : " << signer_name << '\n'
        << "     owner-name  : " << owner_name  << '\n'
        << "     kid         : " << selected_kid.value()
        << " (" << selected_kid->size() << " B, " << kid_src_label << ")\n"
        << "     piid        : " << piid
        << " (" << piid.size() << " B)\n"
        << "     not-before  : " << to_rfc3339(issue_ts) << '\n'
        << "     not-after   : " << to_rfc3339(exp_ts)   << '\n'
        << "     refresh-uri : "
        << (refresh_uri.empty() ? "<none>" : refresh_uri) << '\n'
        << "     x5chain     : "
        << (chain.der.empty()
                ? std::string{constants::kX5ChainDeferredMarker}
                : std::to_string(chain.der.size()) + " cert(s)")
        << '\n';

    return ExitCode::Success;
}

}  // namespace intel::dcap::poe::gen
