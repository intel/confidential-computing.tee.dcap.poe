/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <istream>
#include <string>

#include "inc/exit_codes.h"

namespace intel::dcap::poe::gen {

// Closed enum of artefact families the `print` command understands. kAuto means
// "sniff the input" (JSON-vs-CBOR + top-level shape / CBOR tag); every other
// member forces a strict parse against exactly one family with no autodetect
// fallback. The textual names map 1:1 to the `kind` field emitted by --json.
enum class PrintArtifactType {
    kAuto,
    kIdentifiers,   // platform_identifiers.json (extract output, Appendix D)
    kCtx,           // poe.ctx.cbor (unsigned ctx envelope)
    kTbs,           // poe.tbs.cbor (COSE Sig_Structure)
    kSignedCorim,   // poe.signed.corim (COSE_Sign1)
    kPcm,           // Platform Composition Manifest JSON (Appendix C)
};

// Lets cxxopts parse the --type/-t value straight into the enum. Unknown
// tokens raise failbit so the CLI layer reports a clean Input error.
inline std::istream& operator>>(std::istream& in, PrintArtifactType& type) {
    std::string token;
    in >> token;

    if (token == "identifiers") {
        type = PrintArtifactType::kIdentifiers;
    } else if (token == "ctx") {
        type = PrintArtifactType::kCtx;
    } else if (token == "tbs") {
        type = PrintArtifactType::kTbs;
    } else if (token == "signed-corim") {
        type = PrintArtifactType::kSignedCorim;
    } else if (token == "pcm") {
        type = PrintArtifactType::kPcm;
    } else {
        in.setstate(std::ios::failbit);
    }

    return in;
}

struct PrintParams {
    std::string       inputFile;                      // JSON or CBOR artefact
    PrintArtifactType type    = PrintArtifactType::kAuto;  // --type override
    bool              json    = false;                // --json: machine-readable
    bool              verbose = false;
};

// Pretty-print any tool artefact (platform_identifiers.json, poe.ctx.cbor,
// poe.tbs.cbor, poe.signed.corim, or a PCM JSON) to stdout. Performs a
// structural sanity-check only: it surfaces structural + identity fields but
// does NOT perform trust-anchor or PKIX path validation (that is the POE
// Evaluator's job). Returns Success(0), Input(2) on unreadable/malformed
// input or a --type mismatch, or Internal(4) on a renderer error.
[[nodiscard]] ExitCode run_print(const PrintParams& params);

}  // namespace intel::dcap::poe::gen
