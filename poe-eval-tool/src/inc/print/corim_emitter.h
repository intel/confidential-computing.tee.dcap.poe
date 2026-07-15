/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "poe_corim_parser.h"

namespace intel::dcap::poe::eval {

void emit_corim_json(const eval_lib::CorimData& cd);
void emit_corim_human_readable(const eval_lib::CorimData& cd);

}  // namespace intel::dcap::poe::eval
