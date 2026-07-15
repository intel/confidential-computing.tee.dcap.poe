/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <cstddef>
#include <optional>
#include <string>
#include <vector>

namespace intel::dcap::poe::eval {

enum class InputType {
    kCorim,
    kQuote,
};

[[nodiscard]] std::optional<InputType> detect_input_type(const std::vector<std::byte>& bytes);
[[nodiscard]] std::optional<InputType> input_type_from_str(const std::string& type);
[[nodiscard]] std::string input_type_to_str(InputType type);

}  // namespace intel::dcap::poe::eval
