/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "quote_parser/quote_parser.h"

namespace intel::dcap::poe::eval {

void emit_quote_json(const shared::Quote& quote_data);
void emit_quote_human_readable(const shared::Quote& quote_data);

}  // namespace intel::dcap::poe::eval
