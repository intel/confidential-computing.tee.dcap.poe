/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "format.h"
#include <gtest/gtest.h>

namespace shared = intel::dcap::poe::shared;

TEST(FormatTest, CustomFormatAndEscaping) {
    EXPECT_EQ(shared::format("hello {}", "world"), "hello world");
    EXPECT_EQ(shared::format("number: {}", 42), "number: 42");
    EXPECT_EQ(shared::format("bool: {}/{}", true, false), "bool: true/false");
    EXPECT_EQ(shared::format("hex: {:x} / {:X}", 255, 255), "hex: ff / FF");
    EXPECT_EQ(shared::format("escaped: {{}} or {{{:x}}}", 255), "escaped: {} or {ff}");
    EXPECT_EQ(shared::format("{} + {} = {}", 1, 1, 2), "1 + 1 = 2");
    EXPECT_EQ(shared::format("hello"), "hello");

    // Missing args are treated as empty string
    EXPECT_EQ(shared::format("hello {} {}"), "hello  ");

    // Extra args are ignored
    EXPECT_EQ(shared::format("hello", "world"), "hello");

    // Unmatched braces are printed as is
    EXPECT_EQ(shared::format("foo}{", "bar"), "foo}{");
    EXPECT_EQ(shared::format("{foo", "bar"), "{foo");
    EXPECT_EQ(shared::format("{foo"), "{foo");
    EXPECT_EQ(shared::format("foo{"), "foo{");
    EXPECT_EQ(shared::format("}foo"), "}foo");
    EXPECT_EQ(shared::format("foo}"), "foo}");
}
