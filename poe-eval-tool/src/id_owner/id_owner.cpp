/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_owner/id_owner.h"

#include "exit_code.h"

#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

[[nodiscard]] ExitCode run_id_owner(const std::string& /*poe*/, const std::string& /*reference_quote*/,
                                    const std::optional<std::string>& /*poe_trust_anchor*/,
                                    const std::optional<std::string>& /*verification_timestamp*/,
                                    const std::optional<std::string>& /*cert_out*/, bool /*no_chain_out*/,
                                    bool /*json*/, const std::optional<std::string>& /*config*/,
                                    bool /*no_check_kid*/) {
    // TODO
    return ExitCode::kInternalFailure;
}

}  // namespace intel::dcap::poe::eval
