/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "config_path.h"
#include "scoped_env_var.h"
#include "temp_dir.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <fstream>
#include <optional>
#include <string>

namespace intel::dcap::poe::shared {

namespace {

class ResolveConfigPathTest : public ::testing::Test {
protected:
    test::TempDir tmp_dir;
    static constexpr const char* ENV_VAR = "POE_CONFIG_PATH_UT_TEST_ENV";

    std::string write(const std::string& name) {
        const auto path = (tmp_dir / name).string();
        std::ofstream f(path);
        f << "content";
        return path;
    }
};

TEST_F(ResolveConfigPathTest, EnvVarSetAndExists_ReturnsEnvPath) {
    const auto path = write("env.cfg");
    const test::ScopedEnvVar env(ENV_VAR, path);

    EXPECT_EQ(resolve_config_path(ENV_VAR, /*packaged_default=*/"", /*default_filename=*/"unused.cfg"), path);
}

TEST_F(ResolveConfigPathTest, EnvVarSetButMissing_FallsThroughToPackagedDefault) {
    const auto missing_env = (tmp_dir / "does-not-exist.cfg").string();
    const auto packaged    = write("packaged.cfg");
    const test::ScopedEnvVar env(ENV_VAR, missing_env);

    EXPECT_EQ(resolve_config_path(ENV_VAR, packaged, /*default_filename=*/"unused.cfg"), packaged);
}

TEST_F(ResolveConfigPathTest, EnvVarUnset_PackagedDefaultExists_ReturnsPackagedDefault) {
    const test::ScopedEnvVar env(ENV_VAR, std::nullopt);
    const auto packaged = write("packaged.cfg");

    EXPECT_EQ(resolve_config_path(ENV_VAR, packaged, /*default_filename=*/"unused.cfg"), packaged);
}

TEST_F(ResolveConfigPathTest, PackagedDefaultSetButMissing_DoesNotFallBackToExeRelative) {
    const test::ScopedEnvVar env(ENV_VAR, std::nullopt);
    const auto missing_packaged = (tmp_dir / "does-not-exist.cfg").string();

    // A non-empty packaged_default means "packaged build" — the exe-relative
    // portable lookup must not run even if the packaged path is absent.
    EXPECT_TRUE(resolve_config_path(ENV_VAR, missing_packaged, /*default_filename=*/"unused.cfg").empty());
}

TEST_F(ResolveConfigPathTest, PackagedDefaultEmpty_NoExeRelativeFileFound_ReturnsEmpty) {
    const test::ScopedEnvVar env(ENV_VAR, std::nullopt);
    // The test binary's own directory will not contain this made-up file.
    EXPECT_TRUE(resolve_config_path(ENV_VAR, /*packaged_default=*/"", "poe-config-path-ut-nonexistent.cfg").empty());
}

TEST_F(ResolveConfigPathTest, NothingConfigured_ReturnsEmpty) {
    const test::ScopedEnvVar env(ENV_VAR, std::nullopt);
    EXPECT_TRUE(resolve_config_path(ENV_VAR, /*packaged_default=*/"", "poe-config-path-ut-nonexistent.cfg").empty());
}

// The exe-relative-fallback-found case isn't covered here: exercising it would mean writing a
// file next to the test binary itself (outside this fixture's temp dir), which risks polluting
// or racing with the install/build tree. The fallback's mechanics should be validated end-to-end.

}  // namespace

}  // namespace intel::dcap::poe::shared
