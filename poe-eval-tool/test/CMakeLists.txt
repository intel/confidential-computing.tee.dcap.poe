#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

file(GLOB POE_EVAL_TOOL_TEST_SOURCES
    CONFIGURE_DEPENDS
    "*_ut.cpp"
)

add_executable(PoeEvalToolTests
    ${POE_EVAL_TOOL_TEST_SOURCES}
)

# TODO: Temporary workaround, we need a better way to handle this
target_include_directories(PoeEvalToolTests PRIVATE
    ${CMAKE_SOURCE_DIR}/poe-shared/test
)

target_link_libraries(PoeEvalToolTests PRIVATE
    PoeEvalToolUtility
    GTest::gtest
    GTest::gtest_main
)

include(GoogleTest)
gtest_discover_tests(PoeEvalToolTests TEST_PREFIX "PoeEvalTool.")
