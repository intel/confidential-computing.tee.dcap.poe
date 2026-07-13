/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_code.h"

#include <optional>
#include <iostream>
#include <string>
#include <variant>
#include <vector>

namespace intel::dcap::poe::eval {

struct IdOwnerArgs {
    std::string poe;
    std::string referenceQuote;
    std::optional<std::string> poeTrustAnchor;
    std::optional<std::string> verificationTimestamp;
    std::optional<std::string> certOut;
    bool noChainOut = false;
    bool json       = false;
    std::optional<std::string> config;
    bool noCheckKid = false;
};

void show_id_owner_usage(std::ostream& os = std::cout);
[[nodiscard]] std::variant<ExitCode, IdOwnerArgs> parse_id_owner_args(std::vector<const char*> args);

}  // namespace intel::dcap::poe::eval
