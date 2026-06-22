/*
 * Copyright(c) 2025-2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "generate.h"

#include "atomic_file.h"
#include "cbor_helpers.h"
#include "cert_chain.h"
#include "constants.h"
#include "corim_builder.h"
#include "error_io.h"
#include "key_loader.h"
#include "platform_ids.h"
#include "poe_config.h"

#include <ctime>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>

namespace intel::tools::poe {

ExitCode run_generate(const GenerateParams& params) {
    using cbor_helpers::CborItem;
    using cbor_helpers::cbor_bstr;
    using cbor_helpers::cbor_map;
    using cbor_helpers::cbor_tag;
    using cbor_helpers::cbor_tstr;
    using cbor_helpers::cbor_u;
    using cbor_helpers::map_add;
    using cbor_helpers::serialize;

    // Load config file (defaults to ./poe-gen-tool.yml when --config is not given).
    // Distinguish an explicit --config from the implicit default so that a typoed
    // user-supplied path produces a clear diagnostic instead of silently falling
    // back to defaults and surfacing as a downstream "missing field" error.
    const bool config_explicit = !params.configFile.empty();
    const std::string config_path = config_explicit
        ? params.configFile
        : std::string{constants::kDefaultConfigFileName};
    if (config_explicit && !std::filesystem::exists(config_path)) {
        std::cerr << "[ERROR]: --config file '" << config_path << "' does not exist\n";
        return ExitCode::Input;
    }
    PoeConfig cfg;
    try {
        cfg = load_poe_config(config_path);
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: Failed to load config: " << e.what() << '\n';
        return ExitCode::Input;
    }

    // CLI overrides take precedence over config for all string fields.
    std::string       signer_name = params.signerName.empty() ? cfg.signerName : params.signerName;
    const std::string owner       = params.owner.empty()      ? cfg.owner      : params.owner;
    const std::string explicit_kid = params.kid.empty()       ? cfg.kid        : params.kid;
    const std::string url         = !params.distributionUrl.empty()
        ? params.distributionUrl
        : (cfg.distributionUrl.has_value() ? *cfg.distributionUrl : std::string{});

    // Signer-identity sources: CLI overrides config.
    const std::string pubkey_path = !params.pubkeyFile.empty()
        ? params.pubkeyFile  : cfg.pubkeyFile.value_or(std::string{});
    const std::string cert_path = !params.certFile.empty()
        ? params.certFile    : cfg.certFile.value_or(std::string{});
    const std::string chain_path = !params.certChainFile.empty()
        ? params.certChainFile : cfg.certChainFile.value_or(std::string{});

    if (!pubkey_path.empty() && !cert_path.empty()) {
        std::cerr << "[ERROR]: --pubkey and --cert are mutually exclusive; "
                     "use --cert to also derive signer-name from CN\n";
        return ExitCode::Input;
    }

    // Load optional x5chain first; its leaf may also be used as a kid source.
    CertChain chain;
    std::vector<uint8_t> chain_leaf_kid;  // empty when no chain supplied
    if (!chain_path.empty()) {
        try {
            chain = load_cert_chain_pem(chain_path);
            assert_leaf_supports_es384(chain, chain_path);
            // Optionally drop the self-signed root before applying the size
            // cap, so users near the 10 kB limit can shrink the bundle.
            if (params.stripSelfSignedRoot) {
                strip_self_signed_root(chain, chain_path);
            }
            assert_x5chain_size_within_cap(chain, chain_path);
            chain_leaf_kid = compute_kid_from_cert_der(chain.der.front(), chain_path);
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return ExitCode::Input;
        }
    }

    // Resolve kid (and optionally signer-name) from PEM if a source was given.
    std::vector<uint8_t> kid_bytes;
    enum class KidSource { kExplicit, kDerivedFromPubkey, kDerivedFromCert, kDerivedFromChain };
    KidSource kid_source = KidSource::kExplicit;

    if (!pubkey_path.empty() || !cert_path.empty()) {
        const std::string& pem_source = !pubkey_path.empty() ? pubkey_path : cert_path;
        DerivedSignerInfo derived;
        try {
            derived = derive_signer_info_from_pem(pem_source);
        } catch (const std::exception& e) {
            std::cerr << e.what() << '\n';
            return ExitCode::Input;
        }

        // CN fallback applies only for --cert (a bare pubkey has no subject).
        if (!cert_path.empty() && signer_name.empty() && derived.signerName.has_value()) {
            signer_name = *derived.signerName;
        }

        // If --cert-chain was also supplied, the leaf must match the
        // pubkey/cert we are about to commit to.
        if (!chain_leaf_kid.empty() && chain_leaf_kid != derived.kid) {
            std::cerr << "[ERROR]: leaf certificate in '" << chain_path
                      << "' does not match the key derived from --"
                      << (!pubkey_path.empty() ? "pubkey" : "cert") << " ('"
                      << pem_source << "')\n";
            return ExitCode::Input;
        }

        if (!explicit_kid.empty()) {
            // User pinned kid: verify it matches what the PEM yields.
            std::vector<uint8_t> user_kid;
            try {
                user_kid = decode_kid(explicit_kid);
            } catch (const std::exception& e) {
                return report_error(e.what(), ExitCode::Input);
            }
            if (user_kid != derived.kid) {
                std::cerr << "[ERROR]: --kid does not match SHA-384(SubjectPublicKeyInfo) of '"
                          << pem_source << "'\n";
                return ExitCode::Input;
            }
            kid_bytes = std::move(user_kid);
        } else {
            kid_bytes  = derived.kid;
            kid_source = !pubkey_path.empty() ? KidSource::kDerivedFromPubkey
                                              : KidSource::kDerivedFromCert;
        }
    } else if (!chain_leaf_kid.empty()) {
        // Chain-only source for kid.
        if (!explicit_kid.empty()) {
            std::vector<uint8_t> user_kid;
            try {
                user_kid = decode_kid(explicit_kid);
            } catch (const std::exception& e) {
                return report_error(e.what(), ExitCode::Input);
            }
            if (user_kid != chain_leaf_kid) {
                std::cerr << "[ERROR]: --kid does not match SHA-384(SubjectPublicKeyInfo) "
                             "of leaf certificate in '" << chain_path << "'\n";
                return ExitCode::Input;
            }
            kid_bytes = std::move(user_kid);
        } else {
            kid_bytes  = chain_leaf_kid;
            kid_source = KidSource::kDerivedFromChain;
        }
    } else {
        // No PEM source and no chain: kid must be supplied explicitly.
        if (explicit_kid.empty()) {
            std::cerr << "[ERROR]: kid is required; set 'kid' in " << config_path
                      << ", pass --kid, or use --pubkey/--cert/--cert-chain "
                         "to auto-derive it\n";
            return ExitCode::Input;
        }
        try {
            kid_bytes = decode_kid(explicit_kid);
        } catch (const std::exception& e) {
            return report_error(e.what(), ExitCode::Input);
        }
    }

    if (signer_name.empty()) {
        std::cerr << "[ERROR]: signer_name is required; set 'signer_name' in "
                  << config_path
                  << ", pass --signer-name, or use --cert with a CN in its subject\n";
        return ExitCode::Input;
    }
    if (owner.empty()) {
        std::cerr << "[ERROR]: owner is required; set 'owner' in "
                  << config_path << " or pass --owner\n";
        return ExitCode::Input;
    }

    // Parse platform_identifiers.json
    PlatformIdentifiers platform_ids{};
    try {
        platform_ids = parse_platform_identifiers(params.inputFile);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // Determine issue / expiration timestamps
    std::time_t issue_ts = 0;
    std::time_t exp_ts   = 0;
    try {
        issue_ts = params.issueDate.empty()
            ? std::time(nullptr)
            : parse_iso_date(params.issueDate);
        exp_ts = params.expirationDate.empty()
            ? issue_ts + static_cast<std::time_t>(cfg.validityDays) * constants::kSecondsPerDay
            : parse_iso_date(params.expirationDate);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }
    if (exp_ts <= issue_ts) {
        std::cerr << "[ERROR]: expiration timestamp (" << exp_ts
                  << ") must be strictly greater than issue timestamp ("
                  << issue_ts << ")\n";
        return ExitCode::Input;
    }

    if (params.verbose) {
        const char* kid_src_label =
            kid_source == KidSource::kExplicit          ? "explicit" :
            kid_source == KidSource::kDerivedFromPubkey ? "derived (--pubkey)" :
            kid_source == KidSource::kDerivedFromCert   ? "derived (--cert)" :
                                                          "derived (--cert-chain leaf)";
        // Render kid as lower-case hex so operators can copy/paste it into
        // logs and other tooling. Length is also shown for quick sanity.
        std::string kid_hex;
        kid_hex.reserve(kid_bytes.size() * 2);
        static constexpr char hex_digits[] = "0123456789abcdef";
        for (auto b : kid_bytes) {
            kid_hex.push_back(hex_digits[(b >> 4) & 0xF]);
            kid_hex.push_back(hex_digits[b & 0xF]);
        }
        std::cout << "[INFO] Generating CoRIM Platform Ownership Endorsement\n"
                  << "  signer_name   : " << signer_name              << '\n'
                  << "  owner         : " << owner                    << '\n'
                  << "  kid           : " << kid_hex
                                          << " (" << kid_bytes.size() << " bytes, "
                                          << kid_src_label << ")\n"
                  << "  x5chain       : " << chain.der.size()         << " cert(s)\n"
                  << "  issue_ts      : " << issue_ts                 << '\n'
                  << "  exp_ts        : " << exp_ts                   << '\n'
                  << "  piid (bytes)  : " << platform_ids.piid.size() << '\n';
    }

    // Build poe.ctx.cbor — #6.kPoeCtxTag(poe-ctx-map) per CDDL.
    //   poe-ctx-map = {
    //       1 => uint,            ; ctx-syntax-version
    //       2 => tstr,             ; tool-version
    //       3 => bstr,             ; payload (CBOR-encoded #6.501 CoRIM)
    //       4 => bstr,             ; protected header
    //     ? 5 => [+ bstr],         ; x5chain (DER cert chain)
    //   }
    std::vector<uint8_t> ctx_bytes;
    try {
        auto prot_bytes = serialize(build_protected_header_map(kid_bytes, signer_name, url));
        auto payload_bytes = serialize(build_tagged_corim(
            issue_ts, exp_ts, platform_ids.piid, owner));

        const std::size_t map_size = chain.der.empty() ? 4 : 5;
        CborItem ctx_map = cbor_map(map_size);
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeySyntaxVersion),
                cbor_u(constants::kCtxSyntaxVersion));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyToolVersion),
                cbor_tstr(constants::kToolVersion));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyPayload),   cbor_bstr(payload_bytes));
        map_add(ctx_map.get(), cbor_u(constants::kCtxKeyProtected), cbor_bstr(prot_bytes));
        if (!chain.der.empty()) {
            CborItem chain_arr = cbor_helpers::cbor_arr(chain.der.size());
            for (const auto& der : chain.der) {
                cbor_helpers::arr_push(chain_arr.get(), cbor_bstr(der));
            }
            map_add(ctx_map.get(), cbor_u(constants::kCtxKeyX5Chain), std::move(chain_arr));
        }

        ctx_bytes = serialize(cbor_tag(constants::kPoeCtxTag, std::move(ctx_map)));

    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: CBOR build failed: " << e.what() << '\n';
        return ExitCode::Internal;
    }

    // Atomic write: see atomic_file.h for the full TOCTOU-free contract.
    const std::string out_path = params.outFile.empty()
        ? std::string{constants::kDefaultOutputFileName}
        : params.outFile;
    try {
        atomic_write_file(out_path, ctx_bytes);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Operational);
    }

    if (params.verbose) {
        std::cout << "[OK] Written " << ctx_bytes.size() << " bytes to " << out_path << '\n';
    }
    return ExitCode::Success;
}

}  // namespace intel::tools::poe
