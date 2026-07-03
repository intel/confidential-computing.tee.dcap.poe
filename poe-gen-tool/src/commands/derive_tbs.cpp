/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "derive_tbs.h"

#include "atomic_file.h"
#include "cose_utils.h"
#include "error_io.h"

#include <exception>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

namespace intel::tools::poe {

ExitCode run_derive_tbs(const DeriveTbsParams& params) {
    // load + parse ctx envelope
    CtxEnvelope env{};
    try {
        env = load_ctx_envelope(params.inputFile);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Input);
    }

    // derive TBS
    std::vector<uint8_t> tbs{};
    try {
        tbs = compute_tbs(env.protected_bstr, env.payload_bstr);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Internal);
    }

    // write -- default output path is "<input>.tbs", a literal suffix
    // append (not an extension replacement), expressed via fs::path::concat.
    const std::string out_path = params.outFile.empty()
        ? std::filesystem::path{params.inputFile}.concat(".tbs").string()
        : params.outFile;
    try {
        atomic_write_file(out_path, tbs);
    } catch (const std::exception& e) {
        return report_error(e.what(), ExitCode::Operational);
    }

    // Surface the signing-key locator so the operator can route the TBS to the
    // correct external-signer slot without re-parsing the ctx envelope. A
    // rendering failure here does not invalidate the already-written TBS.
    try {
        const SigningKeyLocator locator = extract_signing_key_locator(env);
        std::cerr << "[INFO] signing-key locator: kid="
                  << (locator.kidHex.empty() ? "(none)" : locator.kidHex);
        if (locator.x5chainDeferred) {
            std::cerr << " x5chain-deferred -- no embedded leaf; supply the "
                         "signer cert chain to 'cat-sig --x5chain' (or "
                         "'sign --x5chain') after signing. The kid alone does "
                         "not tell cat-sig which leaf to embed";
        } else {
            std::cerr << " leaf-cn=\"" << locator.leafSubjectCn.value_or("(none)") << '"';
            if (locator.leafSubjectKeyIdHex) {
                std::cerr << " leaf-ski=" << *locator.leafSubjectKeyIdHex;
            }
        }
        std::cerr << '\n';
    } catch (const std::exception& e) {
        std::cerr << "[WARN] could not derive signing-key locator: " << e.what() << '\n';
    }

    if (params.verbose) {
        std::cout << "[INFO] Derived TBS\n"
                  << "  input        : " << params.inputFile          << '\n'
                  << "  output       : " << out_path                  << '\n'
                  << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                  << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                  << "  tbs          : " << tbs.size()                << " bytes\n";
    }
    return ExitCode::Success;
}

}  // namespace intel::tools::poe
