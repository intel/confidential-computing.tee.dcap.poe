/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "scoped_env_var.h"

#include <gtest/gtest.h>

#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>

#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

namespace intel::dcap::poe::test {

namespace {

constexpr const char* EXISTING_VARIABLE = "POE_SCOPED_ENV_VAR_EXISTING_UT";
constexpr const char* ABSENT_VARIABLE   = "POE_SCOPED_ENV_VAR_ABSENT_UT";
constexpr const char* UNSET_VARIABLE    = "POE_SCOPED_ENV_VAR_UNSET_UT";

class ScopedEnvVarTest : public ::testing::Test {
protected:
    void SetUp() override {
        ASSERT_EQ(::unsetenv(EXISTING_VARIABLE), 0);
        ASSERT_EQ(::unsetenv(ABSENT_VARIABLE), 0);
        ASSERT_EQ(::unsetenv(UNSET_VARIABLE), 0);
    }

    void TearDown() override {
        EXPECT_EQ(::unsetenv(EXISTING_VARIABLE), 0);
        EXPECT_EQ(::unsetenv(ABSENT_VARIABLE), 0);
        EXPECT_EQ(::unsetenv(UNSET_VARIABLE), 0);
    }
};

TEST_F(ScopedEnvVarTest, SettingValueRestoresPriorValue) {
    ASSERT_EQ(::setenv(EXISTING_VARIABLE, "prior", /*overwrite=*/1), 0);

    {
        const ScopedEnvVar scope(EXISTING_VARIABLE, "temporary");
        EXPECT_STREQ(::getenv(EXISTING_VARIABLE), "temporary");
    }

    EXPECT_STREQ(::getenv(EXISTING_VARIABLE), "prior");
}

TEST_F(ScopedEnvVarTest, SettingValueRestoresPriorAbsence) {
    {
        const ScopedEnvVar scope(ABSENT_VARIABLE, "temporary");
        EXPECT_STREQ(::getenv(ABSENT_VARIABLE), "temporary");
    }

    EXPECT_EQ(::getenv(ABSENT_VARIABLE), nullptr);
}

TEST_F(ScopedEnvVarTest, SettingValueUsesViewLength) {
    const std::string backing = "temporary-suffix";
    const ScopedEnvVar scope(ABSENT_VARIABLE, std::string_view(backing).substr(0, 9));

    EXPECT_STREQ(::getenv(ABSENT_VARIABLE), "temporary");
}

TEST_F(ScopedEnvVarTest, TemporarilyUnsettingRestoresPriorValue) {
    ASSERT_EQ(::setenv(UNSET_VARIABLE, "prior", /*overwrite=*/1), 0);

    {
        const ScopedEnvVar scope(UNSET_VARIABLE, std::nullopt);
        EXPECT_EQ(::getenv(UNSET_VARIABLE), nullptr);
    }

    EXPECT_STREQ(::getenv(UNSET_VARIABLE), "prior");
}

TEST(ScopedEnvVarInvalidNameTest, InvalidNamesAreRejected) {
    EXPECT_THROW(ScopedEnvVar("", "value"), std::invalid_argument);
    EXPECT_THROW(ScopedEnvVar("invalid=name", "value"), std::invalid_argument);
    EXPECT_THROW(ScopedEnvVar(std::string_view("embedded\0nul", 12), "value"), std::invalid_argument);
}

TEST(ScopedEnvVarInvalidValueTest, EmbeddedNulIsRejected) {
    EXPECT_THROW(ScopedEnvVar("POE_SCOPED_ENV_VAR_INVALID_VALUE_UT", std::string_view("embedded\0nul", 12)),
                 std::invalid_argument);
}

}  // namespace

}  // namespace intel::dcap::poe::test
