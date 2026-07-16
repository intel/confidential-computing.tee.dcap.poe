/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <ostream>

namespace intel::dcap::poe::gen {

// Process exit codes shared across every command of this tool.
//
//   Success      mode completed; semantic answer is "ok"
//   Operational  external dependency failure: subprocess returned non-zero,
//                provider unreachable, file-write error, signature
//                verification on upstream collateral failed
//   Input        bad CLI usage, missing/conflicting flags, unreadable file,
//                malformed input artefact, unsupported version
//   Policy       mode ran end-to-end; semantic answer is "no" (signature
//                invalid on the artefact under test, PIID mismatch,
//                validity-window mismatch, POE expired)
//   Internal     unexpected internal error / bug
//
// 5..63 reserved for mode-specific extensions; only `sign` currently
// allocates one (SignerTimeout = 5).
enum class ExitCode : int {
    Success       = 0,
    Operational   = 1,
    Input         = 2,
    Policy        = 3,
    Internal      = 4,
    SignerTimeout = 5,
};

inline std::ostream& operator<<(std::ostream& os, ExitCode code) {
    switch (code) {
        case ExitCode::Success:       return os << "Success(0)";
        case ExitCode::Operational:   return os << "Operational(1)";
        case ExitCode::Input:         return os << "Input(2)";
        case ExitCode::Policy:        return os << "Policy(3)";
        case ExitCode::Internal:      return os << "Internal(4)";
        case ExitCode::SignerTimeout: return os << "SignerTimeout(5)";
    }
    return os << "ExitCode(" << static_cast<int>(code) << ")";
}

}  // namespace intel::dcap::poe::gen
