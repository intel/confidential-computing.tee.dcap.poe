#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include(GoogleTest)

file(GLOB POE_SHARED_TEST_SOURCES
    CONFIGURE_DEPENDS
    "*.cpp"
)

add_executable(PoeSharedTests ${POE_SHARED_TEST_SOURCES})

target_link_libraries(PoeSharedTests PRIVATE
    PoeShared
    GTest::gtest
    GTest::gtest_main
)

gtest_discover_tests(PoeSharedTests TEST_PREFIX "PoeShared.")
