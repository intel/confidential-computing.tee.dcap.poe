/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "sign.h"

#include "atomic_file.h"
#include "cose_utils.h"

#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace intel::tools::poe {

int run_sign(const SignParams& params) {
    try {
        // 1. Load + validate ctx envelope, extract x5chain.
        auto env           = load_ctx_envelope(params.inputFile);
        const auto x5chain = extract_x5chain(env.ctx.get());

        // 2. Load key + bind it to the leaf cert BEFORE signing.
        auto pkey = load_ec_p384_private_key(params.keyFile);
        assert_key_matches_cert(pkey.get(), x5chain.front());

        // 3. Compute TBS, sign, self-verify, assemble, write.
        const auto tbs     = compute_tbs(env.protected_bstr, env.payload_bstr);
        const auto raw_sig = sign_ecdsa_es384_raw(pkey.get(), tbs);
        if (!verify_ecdsa_es384_raw(x5chain.front(), tbs, raw_sig)) {
            std::cerr << "[ERROR]: self-verify of fresh signature failed against x5chain[0]\n";
            return 1;
        }

        const auto sign1_bytes = build_cose_sign1(env.protected_bstr, x5chain,
                                                  env.payload_bstr, raw_sig);
        const std::string out_path = params.outFile.empty()
            ? params.inputFile + ".signed.corim"
            : params.outFile;
        atomic_write_file(out_path, sign1_bytes);

        if (params.verbose) {
            std::cout << "[INFO] Signed CoRIM in-process\n"
                      << "  ctx          : " << params.inputFile          << '\n'
                      << "  key          : " << params.keyFile            << '\n'
                      << "  output       : " << out_path                  << '\n'
                      << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                      << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                      << "  x5chain      : " << x5chain.size()            << " cert(s)\n"
                      << "  sign1        : " << sign1_bytes.size()        << " bytes\n"
                      << "  sign         : OK (ES384)\n"
                      << "  self-verify  : OK (vs x5chain[0])\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        return 1;
    }
}

}  // namespace intel::tools::poe
