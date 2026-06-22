/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

// ── Include the source under test ─────────────────────────────────────────────
// Rename 'main' before pulling in the TU so the linker sees only one main().
// This is the single translation unit that owns the POETool.cpp definitions;
// all other test TUs reach parse_arg() via the declaration in cli_types.h.
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic push
#  pragma GCC diagnostic ignored "-Wunused-function"
#endif
#define main poe_tool_original_main_unused
#include "../src/POETool.cpp"  // NOLINT(build/include)
#undef main
#if defined(__GNUC__) || defined(__clang__)
#  pragma GCC diagnostic pop
#endif

#include "poe_tool_test_helpers.h"

// ── Root / global CLI tests ────────────────────────────────────────────────────

TEST(ParseArgTest, NoArgs_PrintsHelpReturnsZero)
{
    auto r = runParse({"poe-gen-tool"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(ParseArgTest, LongHelpFlag_ReturnsZero)
{
    auto r = runParse({"poe-gen-tool", "--help"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(ParseArgTest, ShortHelpFlag_ReturnsZero)
{
    auto r = runParse({"poe-gen-tool", "-h"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Success);
}

TEST(ParseArgTest, VerboseWithNoCommand_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "--verbose"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

// ── version command tests ──────────────────────────────────────────────────────

TEST(ParseArgTest, VersionCommand_ReturnsParsedOptions)
{
    auto r = runParse({"poe-gen-tool", "version"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_EQ(std::get<ParsedOptions>(r).command, Command::kVersion);
    EXPECT_FALSE(std::get<ParsedOptions>(r).verbFlag);
}

TEST(ParseArgTest, VersionWithExtraArg_ReturnsUsageError)
{
    auto r = runParse({"poe-gen-tool", "version", "unexpected"});
    ASSERT_TRUE(std::holds_alternative<ExitCode>(r));
    EXPECT_EQ(std::get<ExitCode>(r), ExitCode::Input);
}

TEST(ParseArgTest, VerboseFlagBeforeVersion_PropagatesVerbose)
{
    auto r = runParse({"poe-gen-tool", "--verbose", "version"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    const auto& opts = std::get<ParsedOptions>(r);
    EXPECT_EQ(opts.command, Command::kVersion);
    EXPECT_TRUE(opts.verbFlag);
}

TEST(ParseArgTest, ShortVerboseFlagBeforeVersion_PropagatesVerbose)
{
    auto r = runParse({"poe-gen-tool", "-v", "version"});
    ASSERT_TRUE(std::holds_alternative<ParsedOptions>(r));
    EXPECT_TRUE(std::get<ParsedOptions>(r).verbFlag);
}
