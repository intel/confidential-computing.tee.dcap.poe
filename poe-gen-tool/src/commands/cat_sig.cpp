/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cat_sig.h"

#include "atomic_file.h"
#include "cose_utils.h"
#include "utility.h"

#include <cstddef>
#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace intel::tools::poe {

int run_cat_sig(const CatSigParams& params) {
    try {
        // 1. Load + validate ctx envelope, extract x5chain.
        auto env           = load_ctx_envelope(params.inputFile);
        const auto x5chain = extract_x5chain(env.ctx.get());

        // 2. Load signature (raw r||s or DER) and verify against the leaf BEFORE writing.
        const auto sig_bytes = read_file_bytes(params.signatureFile);
        const auto raw_sig   = normalize_es384_signature(sig_bytes);
        const auto tbs       = compute_tbs(env.protected_bstr, env.payload_bstr);
        if (!verify_ecdsa_es384_raw(x5chain.front(), tbs, raw_sig)) {
            std::cerr << "[ERROR]: signature does NOT verify against the leaf "
                         "certificate (x5chain[0]). Check that the "
                         ".sig was produced by signing the TBS for THIS .ctx.\n";
            return 1;
        }

        // 3. Assemble + write.
        const auto sign1_bytes = build_cose_sign1(env.protected_bstr, x5chain,
                                                  env.payload_bstr, raw_sig);
        const std::string out_path = params.outFile.empty()
            ? params.inputFile + ".signed.corim"
            : params.outFile;
        atomic_write_file(out_path, sign1_bytes);

        if (params.verbose) {
            std::cout << "[INFO] Assembled signed CoRIM\n"
                      << "  ctx          : " << params.inputFile          << '\n'
                      << "  signature    : " << params.signatureFile      << '\n'
                      << "  sig format   : "
                      << (sig_bytes.size() == raw_sig.size() ? "raw r||s" : "DER")
                      << " (" << sig_bytes.size() << " bytes on disk)\n"
                      << "  output       : " << out_path                  << '\n'
                      << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                      << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                      << "  x5chain      : " << x5chain.size()            << " cert(s)\n"
                      << "  sign1        : " << sign1_bytes.size()        << " bytes\n"
                      << "  verify       : OK (ES384 vs x5chain[0])\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        return 1;
    }
}

}  // namespace intel::tools::poe
