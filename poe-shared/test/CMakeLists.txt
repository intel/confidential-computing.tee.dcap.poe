#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include(GoogleTest)

file(GLOB_RECURSE POE_TEST_UTILS_SOURCES
    CONFIGURE_DEPENDS
    "utils/*.cpp"
)

# Test-support library
add_library(PoeTestUtils STATIC ${POE_TEST_UTILS_SOURCES})

target_link_libraries(PoeTestUtils PUBLIC
    PoeShared
    poe_compiler_settings
)

target_include_directories(PoeTestUtils PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/utils/inc)

target_compile_definitions(PoeTestUtils PUBLIC
    POE_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/data"
)

file(GLOB POE_SHARED_TEST_SOURCES
    CONFIGURE_DEPENDS
    "*_ut.cpp"
)

add_executable(PoeSharedTests ${POE_SHARED_TEST_SOURCES})

target_link_libraries(PoeSharedTests PRIVATE
    PoeShared
    PoeTestUtils
    GTest::gtest
    GTest::gtest_main
)

gtest_discover_tests(PoeSharedTests TEST_PREFIX "PoeShared.")
