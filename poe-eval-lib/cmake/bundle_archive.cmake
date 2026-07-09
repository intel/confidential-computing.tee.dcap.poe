#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Merge several static archives into one self-contained archive using an
# ar MRI script. Invoked at build time via:
#   cmake -DAR=<ar> -DMRI=<script> -P bundle_archive.cmake
#

execute_process(
    COMMAND "${AR}" -M
    INPUT_FILE "${MRI}"
    RESULT_VARIABLE _rc
)

if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "Failed to bundle static archive (ar returned ${_rc})")
endif()
