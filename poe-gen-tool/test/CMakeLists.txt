#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

include(GoogleTest)

# Single test binary containing all unit tests.
# poe_tool_ut.cpp includes main.cpp directly (with 'main' macro-renamed) so
# that parse_arg() and the internal types are testable without any source
# modifications.  cxxopts must be in scope for the included translation unit.
file(GLOB_RECURSE POE_GEN_TOOL_TEST_SOURCES
    CONFIGURE_DEPENDS
    "*_ut.cpp"
)

add_executable(PoeGenToolTests ${POE_GEN_TOOL_TEST_SOURCES})

target_link_libraries(PoeGenToolTests PRIVATE
    PoeGenToolUtility
    PoeTestUtils
    cxxopts
    yaml-cpp
    GTest::gtest
    GTest::gtest_main
)

gtest_discover_tests(PoeGenToolTests TEST_PREFIX "PoeGenTool.")
