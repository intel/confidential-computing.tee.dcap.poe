/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "child_handle.h"

namespace intel::dcap::poe::gen::detail {

// Cleanup policy is intentionally independent of ProcessIo. The coordinator
// closes data pipes first and then asks this seam to retain, signal, and reap
// only the owned direct child/group identity.
enum class TerminationMode { GRACEFUL, IMMEDIATE };

ChildExit terminate_and_reap(ChildHandle& child, TerminationMode mode);

}  // namespace intel::dcap::poe::gen::detail
