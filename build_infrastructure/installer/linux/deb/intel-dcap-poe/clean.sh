#!/usr/bin/env bash
#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#


set -euo pipefail

SCRIPT_DIR=$(dirname "$0")
COMMON_DIR="${SCRIPT_DIR}/../../common/intel-dcap-poe"

rm -f ${SCRIPT_DIR}/libintel-dcap-poe-dev*.deb
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.deb
rm -f ${SCRIPT_DIR}/intel-dcap-poe*dbgsym*.ddeb
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.tar.gz
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.tar.xz
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.dsc
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.changes
rm -f ${SCRIPT_DIR}/intel-dcap-poe*.buildinfo
rm -f ${COMMON_DIR}/gen_source.py
rm -rf ${COMMON_DIR}/output
