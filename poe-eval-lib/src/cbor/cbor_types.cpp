/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "cbor/cbor_types.h"
#include <cbor.h>

namespace intel::dcap::poe::eval_lib::cbor {

void CborItemDeleter::operator()(cbor_item_t* ptr) const {
    if (ptr) {
        cbor_decref(&ptr);
    }
}

}  // namespace intel::dcap::poe::eval_lib::cbor