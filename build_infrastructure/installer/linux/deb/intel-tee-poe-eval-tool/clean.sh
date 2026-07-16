#!/usr/bin/env bash
#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#


set -euo pipefail

SCRIPT_DIR=$(dirname "$0")
COMMON_DIR="${SCRIPT_DIR}/../../common/intel-tee-poe-eval-tool"

rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.deb
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*dbgsym*.ddeb
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.tar.gz
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.tar.xz
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.dsc
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.changes
rm -f ${SCRIPT_DIR}/intel-tee-poe-eval-tool*.buildinfo
rm -f ${COMMON_DIR}/gen_source.py
rm -rf ${COMMON_DIR}/output
