/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "derive_tbs.h"

#include "atomic_file.h"
#include "cose_utils.h"

#include <exception>
#include <iostream>
#include <string>
#include <vector>

namespace intel::tools::poe {

int run_derive_tbs(const DeriveTbsParams& params) {
    try {
        auto env       = load_ctx_envelope(params.inputFile);
        const auto tbs = compute_tbs(env.protected_bstr, env.payload_bstr);

        const std::string out_path =
            params.outFile.empty() ? params.inputFile + ".tbs" : params.outFile;
        atomic_write_file(out_path, tbs);

        if (params.verbose) {
            std::cout << "[INFO] Derived TBS\n"
                      << "  input        : " << params.inputFile          << '\n'
                      << "  output       : " << out_path                  << '\n'
                      << "  protected    : " << env.protected_bstr.size() << " bytes\n"
                      << "  payload      : " << env.payload_bstr.size()   << " bytes\n"
                      << "  tbs          : " << tbs.size()                << " bytes\n";
        }
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "[ERROR]: " << e.what() << '\n';
        return 1;
    }
}

}  // namespace intel::tools::poe
