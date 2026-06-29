/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sign.h"

#include "atomic_file.h"
#include "cose_utils.h"
#include "error_io.h"

#include <exception>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <vector>

namespace intel::tools::poe {

namespace {

constexpr const char* kDebugCnPrefix = "[DEBUG] ";

// Replace control characters (newlines, tabs, etc.) so an attacker-influenced
// leaf CN cannot inject extra log lines or corrupt the diagnostic output.
std::string sanitize_for_log(const std::string& s) {
    std::string out = s;
    for (char& ch : out) {
        if (static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f) ch = '?';
    }
    return out;
}

void warn_if_debug_certificate(const std::vector<uint8_t>& leaf_der) {
    const std::optional<std::string> cn = subject_common_name(leaf_der);
    if (cn && cn->rfind(kDebugCnPrefix, 0) == 0) {
        std::cerr << "[WARN] Signing with a [DEBUG] identity (leaf CN: "
                  << sanitize_for_log(*cn)
                  << "); the resulting POE is not suitable for production "
                     "use.\n";
    }
}

}  // namespace

ExitCode run_sign(const SignParams& params) {
    // load + validate inputs
    CtxEnvelope env{};
    CtxX5Chain x5{};
    EvpPkeyPtr pkey{};
    try {
        env  = load_ctx_envelope(params.inputFile);
        x5   = extract_x5chain(env.inner_map);
        if (!x5.present || x5.deferred) {
            return report_error("'sign' requires an embedded x5chain in the ctx envelope; "
                                "rebuild with 'generate --cert-chain'",
                                ExitCode::Input);
        }
        warn_if_debug_certificate(x5.chain.front());
        pkey = load_ec_p384_private_key(params.keyFile);
        assert_key_matches_cert(pkey.get(), x5.chain.front());
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // derive TBS, sign, self-verify against the leaf cert.
    std::vector<uint8_t> tbs{};
    std::vector<uint8_t> raw_sig{};
    bool self_verified = false;
    try {
        tbs           = compute_tbs(env.protected_bstr, env.payload_bstr);
        raw_sig       = sign_ecdsa_es384_raw(pkey.get(), tbs);
        self_verified = verify_ecdsa_es384_raw(x5.chain.front(), tbs, raw_sig);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Internal);
    }
    if (!self_verified) {
        return report_error("self-verify of fresh signature failed against x5chain[0]",
                            ExitCode::Policy);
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
        std::cout << "[INFO] Signed CoRIM in-process\n"
                  << "  ctx          : " << params.inputFile          << '\n'
                  << "  key          : " << params.keyFile            << '\n'
                  << "  output       : " << out_path                  << '\n'
                  << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                  << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                  << "  x5chain      : " << x5.chain.size()            << " cert(s)\n"
                  << "  sign1        : " << sign1_bytes.size()        << " bytes\n"
                  << "  sign         : OK (ES384)\n"
                  << "  self-verify  : OK (vs x5chain[0])\n";
    }
    return ExitCode::Success;
}

}  // namespace intel::tools::poe
