/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cat_sig.h"

#include "atomic_file.h"
#include "cose_utils.h"
#include "error_io.h"
#include "key_loader.h"
#include "utility.h"

#include <cstddef>
#include <exception>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace intel::tools::poe {

ExitCode run_cat_sig(const CatSigParams& params) {
    // load + validate inputs
    CtxEnvelope env{};
    CtxX5Chain x5{};
    std::vector<uint8_t> sig_bytes{};
    std::vector<uint8_t> raw_sig{};
    try {
        env       = load_ctx_envelope(params.inputFile);
        x5        = extract_x5chain(env.inner_map);
        if (!x5.present || x5.deferred) {
            return report_error("'cat-sig' requires an embedded x5chain in the ctx envelope; "
                                "rebuild with 'generate --cert-chain'",
                                ExitCode::Input);
        }
        sig_bytes = read_file_bytes(params.signatureFile);
        raw_sig   = require_raw_es384_signature(sig_bytes);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // derive TBS, verify signature against the leaf cert.
    std::vector<uint8_t> tbs{};
    bool verified = false;
    try {
        tbs      = compute_tbs(env.protected_bstr, env.payload_bstr);
        verified = verify_ecdsa_es384_raw(x5.chain.front(), tbs, raw_sig);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Internal);
    }
    if (!verified) {
        return report_error("signature does NOT verify against the leaf "
                            "certificate (x5chain[0]). Check that the "
                            ".sig was produced by signing the TBS for THIS .ctx.",
                            ExitCode::Policy);
    }

    // Advisory: warn when the ctx-frozen kid no longer identifies the shipping leaf.
    try {
        const std::optional<std::vector<uint8_t>> frozen_kid =
            extract_protected_header_kid(env.protected_bstr);
        if (frozen_kid &&
            *frozen_kid != compute_kid_from_cert_der(x5.chain.front(), params.inputFile)) {
            std::cerr << "[WARN] ctx kid does not match the shipping x5chain leaf "
                         "public key (SHA-384 of its SubjectPublicKeyInfo); the "
                         "frozen kid may have been pinned as a literal\n";
        }
    } catch (const std::exception& e) {
        if (params.verbose) {
            std::cerr << "[INFO] kid cross-check skipped: " << e.what() << '\n';
        }
    }

    // assemble + write
    std::vector<uint8_t> sign1_bytes{};
    try {
        sign1_bytes = build_cose_sign1(env.protected_bstr, x5.chain,
                                       env.payload_bstr, raw_sig);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Internal);
    }
    // Default output path is "<input>.signed.corim" -- a literal suffix
    // append (not an extension replacement), expressed via fs::path::concat
    // so the operation is anchored in std::filesystem types.
    const std::string out_path = params.outFile.empty()
        ? std::filesystem::path{params.inputFile}.concat(".signed.corim").string()
        : params.outFile;
    try {
        atomic_write_file(out_path, sign1_bytes);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Operational);
    }

    if (params.verbose) {
        std::cout << "[INFO] Assembled signed CoRIM\n"
                  << "  ctx          : " << params.inputFile          << '\n'
                  << "  signature    : " << params.signatureFile      << '\n'
                  << "  sig format   : raw r||s (" << sig_bytes.size()
                  << " bytes on disk)\n"
                  << "  output       : " << out_path                  << '\n'
                  << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                  << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                  << "  x5chain      : " << x5.chain.size()            << " cert(s)\n"
                  << "  sign1        : " << sign1_bytes.size()        << " bytes\n"
                  << "  verify       : OK (ES384 vs x5chain[0])\n";
    }
    return ExitCode::Success;
}

}  // namespace intel::tools::poe
