/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <memory>

struct cbor_item_t;

namespace intel::dcap::poe::eval_lib::cbor {

struct CborItemDeleter {
    void operator()(cbor_item_t* ptr) const;
};

using cbor_item_uptr = std::unique_ptr<cbor_item_t, CborItemDeleter>;

}  // namespace intel::dcap::poe::eval_lib::cbor
