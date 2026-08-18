#
# Copyright(c) 2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#
# Merge several static archives into one self-contained archive using an
# ar MRI script. Invoked at build time via:
#   cmake -DAR=<ar> -DOUTPUT=<archive> -DINPUTS=<a.a;b.a>
#         -P bundle_archive.cmake
#
# MRI paths are relative to the output directory. This keeps workspace paths
# out of the script.
#

get_filename_component(_output_dir "${OUTPUT}" DIRECTORY)
get_filename_component(_output_name "${OUTPUT}" NAME)
set(_mri "${OUTPUT}.mri")

file(WRITE "${_mri}" "create ${_output_name}\n")
foreach(_archive IN LISTS INPUTS)
    file(RELATIVE_PATH _relative_archive "${_output_dir}" "${_archive}")
    file(APPEND "${_mri}" "addlib ${_relative_archive}\n")
endforeach()
file(APPEND "${_mri}" "save\nend\n")

execute_process(
    COMMAND "${AR}" -M
    INPUT_FILE "${_mri}"
    WORKING_DIRECTORY "${_output_dir}"
    RESULT_VARIABLE _rc
)

file(REMOVE "${_mri}")

if(NOT _rc EQUAL 0)
    message(FATAL_ERROR "Failed to bundle static archive (ar returned ${_rc})")
endif()
