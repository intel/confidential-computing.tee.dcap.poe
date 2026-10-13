/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "commands/prepare.h"

#include "commands/verify_devid.h"
#include "config/poe_config.h"
#include "config/verification_options.h"
#include "constants.h"
#include "error_io.h"
#include "file_utils.h"
#include "platform_identifiers/parser.h"

#include <cerrno>
#include <cstring>
#include <cstddef>
#include <filesystem>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include <stdlib.h>

#include "commands/derive_tbs.h"
#include "commands/extract.h"
#include "commands/generate.h"

namespace intel::dcap::poe::gen {

namespace {

[[nodiscard]] bool has_devid_provider(const PoeConfig& config, const PrepareParams& params) {
    const VerificationCliOverrides overrides{
        .provider       = params.trustedDevidProvider,
        .timeoutSeconds = params.trustedDevidProviderTimeout,
        .pcmTrustAnchor = std::nullopt,
    };
    return resolve_verification_options(config.verifyDeviceIds, overrides).provider.has_value();
}

[[nodiscard]] bool has_device_ids(const std::filesystem::path& identifiers_json) {
    std::vector<std::byte> raw_bytes = shared::read_file<std::vector<std::byte>>(
        identifiers_json, constants::kMaxIdentifiersJsonBytes, /*not_empty=*/true);

    const auto identifiers = parse_identifiers(raw_bytes);
    return identifiers.device_ids().has_value();
}

}  // namespace

ExitCode run_prepare(const PrepareParams& params) {
    const auto log = [&](const std::string& msg) {
        if (params.verbose) {
            std::cerr << "[INFO] prepare: " << msg << '\n';
        }
    };

    // Resolve and validate configuration.
    const ConfigSource config_source = make_config_source(params.configFile);
    PoeConfig config;
    try {
        config = resolve_config(config_source);
    } catch (const std::exception& error) {
        return report_error("Failed to load config: " + std::string{error.what()},
                            ExitCode::Input);
    }

    bool has_trusted_devid_provider = false;
    try {
        has_trusted_devid_provider = has_devid_provider(config, params);
    } catch (const std::invalid_argument& error) {
        return report_error("Invalid verify-devid options: " + std::string{error.what()},
                            ExitCode::Input);
    } catch (const std::exception& error) {
        return report_error(error.what(), ExitCode::Internal);
    }

    // Resolve output paths (SAS defaults: poe.ctx.cbor / poe.tbs.cbor).
    const std::string ctx_out = params.outCtxFile.empty()
        ? std::string{constants::kDefaultOutputFileName}
        : params.outCtxFile;
    const std::string tbs_out = params.outTbsFile.empty()
        ? std::string{constants::kDefaultTbsFileName}
        : params.outTbsFile;

    // derive-tbs reads ctx_out and writes tbs_out; identical paths would clobber
    // the ctx envelope that the later cat-sig step still needs (SAS 2.1.2.7).
    if (ctx_out == tbs_out) {
        std::cerr << "[ERROR]: prepare: --out-ctx and --out-tbs resolve to the "
                     "same path (" << ctx_out << "); refusing to overwrite the "
                     "ctx envelope required by cat-sig\n";
        return ExitCode::Input;
    }

    // Resolve the extract input type up front: run_extract requires a concrete
    // type, so prepare performs the same autodetect the `extract` CLI does.
    InputType type = params.type;
    if (type == InputType::kNone) {
        const auto detected = detect_input_type(params.inputFile);
        if (!detected) {
            std::cerr << "[ERROR]: prepare: --type omitted and source kind could "
                         "not be autodetected from "
                      << params.inputFile << '\n';
            return ExitCode::Input;
        }
        type = *detected;
    }

    std::error_code ec;
    const auto tmp_dir = std::filesystem::temp_directory_path(ec);
    if (ec) {
        std::cerr << "[ERROR]: prepare: failed to locate temp directory: "
                  << ec.message() << '\n';
        return ExitCode::Operational;
    }

    // Reserve a private intermediate working directory with mkdtemp: it creates
    // a directory with 0700 permissions and a unique name, so a stale entry left
    // by a crashed run, a reused PID, or an attacker-pre-created symlink at a
    // predictable name cannot be targeted. The platform-identifiers JSON (which
    // holds PIID/PRID material) is written inside it by run_extract(); because
    // only the owner can traverse a 0700 directory, no other user can observe or
    // replace it. We assume a trusted local environment; the whole directory is
    // removed before returning and the operator never sees it.
    std::string dir_template = (tmp_dir / "poe-prepare-XXXXXX").string();
    if (::mkdtemp(dir_template.data()) == nullptr) {
        std::cerr << "[ERROR]: prepare: failed to create temporary directory in "
                  << tmp_dir << ": " << std::strerror(errno) << '\n';
        return ExitCode::Operational;
    }
    const std::filesystem::path priv_dir = dir_template;
    const std::string raw_identifiers_json =
        (priv_dir / "platform-identifiers.raw.json").string();
    const std::string annotated_identifiers_json =
        (priv_dir / "platform-identifiers.annotated.json").string();


    const ExitCode rc = [&]() -> ExitCode {
        // Stage 1: extract -> private raw platform identifiers.
        log("step 1/4 extract -> platform identifiers (intermediate)");
        if (const ExitCode r = run_extract(type, params.inputFile, params.verbose,
                                           raw_identifiers_json, params.includeDeviceIds);
            r != ExitCode::Success) {
            return r;
        }

        bool device_ids_present = false;
        try {
            device_ids_present = has_device_ids(std::filesystem::path{raw_identifiers_json});
        } catch (const std::exception& error) {
            return report_error(error.what(), ExitCode::Internal);
        }

        std::string generate_input = raw_identifiers_json;
        if (device_ids_present && has_trusted_devid_provider) {
            // Stage 2: delegate verification to the standalone command. The
            // raw and annotated handoffs remain distinct private files.
            log("step 2/4 verify device IDs -> annotated handoff");
            VerifyDevidParams vp;
            vp.inputFile                   = raw_identifiers_json;
            vp.type                        = VerifyDevidInputType::kIdentifiers;
            vp.config                      = config;
            vp.trustedDevidProvider        = params.trustedDevidProvider;
            vp.trustedDevidProviderTimeout = params.trustedDevidProviderTimeout;
            vp.outFile                     = annotated_identifiers_json;
            vp.verbose                     = params.verbose;
            if (const ExitCode r = run_verify_devid(vp); r != ExitCode::Success) {
                return r;
            }
            generate_input = annotated_identifiers_json;
        }

        // Stage 3: generate -> ctx envelope, using the resolved config.
        log("step 3/4 generate -> " + ctx_out);
        GenerateParams gp;
        gp.inputFile                 = generate_input;
        gp.outFile                   = ctx_out;
        gp.config                    = config;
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

        // Stage 4: derive-tbs -> Sig_Structure for the external signer.
        log("step 4/4 derive-tbs -> " + tbs_out);
        DeriveTbsParams dp;
        dp.inputFile = ctx_out;
        dp.outFile   = tbs_out;
        dp.verbose   = params.verbose;
        return run_derive_tbs(dp);
    }();

    // The intermediate holds PIID/PRID material, so cleanup is mandatory, not
    // best-effort: remove the whole private directory. If it survives a failed
    // removal, surface Operational (but never mask an earlier stage failure).
    // remove_all() and exists() use separate error_codes so the reported reason
    // is the actual removal error.
    std::error_code rm_ec;
    std::filesystem::remove_all(priv_dir, rm_ec);
    std::error_code exists_ec;
    const bool still_present = std::filesystem::exists(priv_dir, exists_ec);
    if (still_present) {
        const std::string reason = rm_ec ? rm_ec.message() : exists_ec.message();
        std::cerr << "[ERROR]: prepare: failed to remove temporary directory '"
                  << priv_dir.string() << "': " << reason << '\n';
        if (rc == ExitCode::Success) {
            return ExitCode::Operational;
        }
    }

    if (rc == ExitCode::Success) {
        log("done: wrote " + ctx_out + " and " + tbs_out);
    }
    return rc;
}

}  // namespace intel::dcap::poe::gen
