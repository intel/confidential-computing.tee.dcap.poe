/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/issue.h"

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <string>

#include <unistd.h>

#include "commands/extract.h"
#include "commands/generate.h"
#include "commands/sign.h"
#include "constants.h"
#include "utility.h"

namespace intel::dcap::poe::gen {

ExitCode run_issue(const IssueParams& params) {
    const auto log = [&](const std::string& msg) {
        if (params.verbose) {
            std::cerr << "[INFO] issue: " << msg << '\n';
        }
    };

    // Resolve output path (default: <input_basename>.signed.corim.cbor).
    const std::string signed_out = params.outFile.empty()
        ? default_signed_corim_path_from_input(params.inputFile)
        : params.outFile;

    // Resolve the extract input type up front: run_extract requires a concrete
    // type, so issue performs the same autodetect the `extract` CLI does.
    InputType type = params.type;
    if (type == InputType::kNone) {
        const auto detected = detect_input_type(params.inputFile);
        if (!detected) {
            std::cerr << "[ERROR]: issue: --type omitted and source kind could "
                         "not be autodetected from "
                      << params.inputFile << '\n';
            return ExitCode::Input;
        }
        type = *detected;
    }

    // Intermediate platform-identifiers JSON and unsigned ctx envelope carry
    // PIID/PRID material. Stage them inside a private, 0700 temp directory
    // created with mkdtemp(3): unpredictable names defeat symlink/hardlink
    // pre-planting and collisions with concurrent invocations in a shared
    // temp dir. The whole directory is removed before returning; the operator
    // never sees it.
    std::error_code ec;
    const auto tmp_dir = std::filesystem::temp_directory_path(ec);
    if (ec) {
        std::cerr << "[ERROR]: issue: cannot resolve temporary directory: "
                  << ec.message() << '\n';
        return ExitCode::Operational;
    }
    std::string dir_template = (tmp_dir / "poe-issue-XXXXXX").string();
    if (::mkdtemp(dir_template.data()) == nullptr) {
        std::cerr << "[ERROR]: issue: cannot create private temp directory in '"
                  << tmp_dir.string() << "': " << std::strerror(errno) << '\n';
        return ExitCode::Operational;
    }
    const std::filesystem::path work_dir = dir_template;
    const std::string temp_json = (work_dir / "identifiers.json").string();
    const std::string temp_ctx  = (work_dir / "ctx.cbor").string();

    const ExitCode rc = [&]() -> ExitCode {
        // Stage 1: extract -> intermediate platform identifiers.
        log("step 1/3 extract -> platform identifiers (intermediate)");
        if (const ExitCode r = run_extract(type, params.inputFile, params.verbose,
                                           temp_json, params.includeDeviceIds);
            r != ExitCode::Success) {
            return r;
        }

        // Stage 2: generate -> intermediate ctx envelope.
        log("step 2/3 generate -> ctx envelope (intermediate)");
        GenerateParams gp;
        gp.inputFile                 = temp_json;
        gp.outFile                   = temp_ctx;
        gp.config                    = make_config_source(params.configFile);
        gp.signerName                = params.signerName;
        gp.ownerName                 = params.ownerName;
        gp.kid                       = params.kid;
        gp.notBefore                 = params.notBefore;
        gp.notAfter                  = params.notAfter;
        gp.lifetimeDays              = params.lifetimeDays;
        gp.lifetimeDaysSet           = params.lifetimeDaysSet;
        gp.refreshUri                = params.refreshUri;
        gp.x5chainFile               = params.x5chainFile;
        gp.pubkeyFile                = params.pubkeyFile;
        gp.stripSelfSignedRoot       = params.stripSelfSignedRoot;
        gp.noCheckKid                = params.noCheckKid;
        gp.allowValidityExceedsChain = params.allowValidityExceedsChain;
        gp.verbose                   = params.verbose;
        if (const ExitCode r = run_generate(gp); r != ExitCode::Success) {
            return r;
        }

        // Stage 3: sign -> final COSE_Sign1 CoRIM.
        log("step 3/3 sign -> " + signed_out);
        SignParams sp;
        sp.inputFile = temp_ctx;
        sp.keyFile   = params.keyFile;
        sp.outFile   = signed_out;
        sp.verbose   = params.verbose;
        return run_sign(sp);
    }();

    // Cleanup is mandatory: the intermediates hold identifier material and must
    // not linger. Remove the whole private directory; if it survives, surface
    // Operational without masking an earlier stage failure.
    std::filesystem::remove_all(work_dir, ec);
    if (std::filesystem::exists(work_dir, ec)) {
        std::cerr << "[ERROR]: issue: failed to remove temporary directory '"
                  << work_dir.string() << "': " << ec.message() << '\n';
        if (rc == ExitCode::Success) {
            return ExitCode::Operational;
        }
    }

    if (rc == ExitCode::Success) {
        log("done: wrote " + signed_out);
    }
    return rc;
}

}  // namespace intel::dcap::poe::gen
