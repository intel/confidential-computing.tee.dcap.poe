/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "exit_codes.h"

#include <gtest/gtest.h>

#include <sstream>
#include <string>

using namespace intel::dcap::poe::gen;

namespace {

std::string render(ExitCode code) {
    std::ostringstream oss;
    oss << code;
    return oss.str();
}

}  // namespace

TEST(ExitCodeStream, KnownCodesRenderNameAndValue) {
    EXPECT_EQ(render(ExitCode::Success),       "Success(0)");
    EXPECT_EQ(render(ExitCode::Operational),   "Operational(1)");
    EXPECT_EQ(render(ExitCode::Input),         "Input(2)");
    EXPECT_EQ(render(ExitCode::Policy),        "Policy(3)");
    EXPECT_EQ(render(ExitCode::Internal),      "Internal(4)");
    EXPECT_EQ(render(ExitCode::SignerTimeout), "SignerTimeout(5)");
}

TEST(ExitCodeStream, UnknownCodeRendersNumericFallback) {
    EXPECT_EQ(render(static_cast<ExitCode>(42)), "ExitCode(42)");
}
