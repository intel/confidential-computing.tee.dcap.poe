/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "exit_code.h"

#include <optional>
#include <string>

namespace intel::dcap::poe::eval {

[[nodiscard]] ExitCode run_print(const std::string& input_file, const std::optional<std::string>& type, bool json);

}  // namespace intel::dcap::poe::eval
