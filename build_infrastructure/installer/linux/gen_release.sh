#!/usr/bin/env bash
#
# Copyright(c) 2025-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

set -euo pipefail

SCRIPT_DIR=$(dirname "$0")
ROOT_DIR=$(cd "${SCRIPT_DIR}/../../.." && pwd)

POE_VERSION=${1:-"9.9.9.9"}

OUTPUT_DIR=${ROOT_DIR}/output
mkdir -p "${OUTPUT_DIR}"
cd "${OUTPUT_DIR}"

rel_dir_base=intel_tee_poe-gen-tool
rel_dir_name=${rel_dir_base}_v${POE_VERSION}

rm -rf "${rel_dir_base}"*
pushd "${ROOT_DIR}"
make clean STATIC_BINARY=1
make RELEASE=1 STATIC_BINARY=1
popd

mkdir "${rel_dir_name}"
if [ ! -f "${ROOT_DIR}/build/Release-static/bin/poe-gen-tool" ]; then
    echo "ERROR: poe-gen-tool not found"
    exit 1
fi
cp "${ROOT_DIR}/build/Release-static/bin/poe-gen-tool" "${rel_dir_name}"
cp "${ROOT_DIR}/poe-gen-tool/README.md" "${rel_dir_name}"
cp "${ROOT_DIR}/poe-gen-tool/poe-gen-tool.cfg.sample" "${rel_dir_name}"
cp "${ROOT_DIR}/License.txt" "${rel_dir_name}"
mkdir -p "${rel_dir_name}/schemas"
cp "${ROOT_DIR}/poe-gen-tool/schemas/"* "${rel_dir_name}/schemas"

# Set restrictive permissions: executable 0755, docs 0644
chmod 0755 "${rel_dir_name}/poe-gen-tool"
chmod 0644 "${rel_dir_name}/README.md" "${rel_dir_name}/License.txt" \
    "${rel_dir_name}/poe-gen-tool.cfg.sample" \
    "${rel_dir_name}/schemas/"*

tar cvpzf "${rel_dir_name}.tar.gz" "${rel_dir_name}" --remove-files
rmdir "${rel_dir_name}" 2>/dev/null || true

# --- poe-eval-tool standalone package ---
eval_rel_dir_base=intel_tee_poe-eval-tool
eval_rel_dir_name=${eval_rel_dir_base}_v${POE_VERSION}

rm -rf "${eval_rel_dir_base}"*

mkdir "${eval_rel_dir_name}"
if [ ! -f "${ROOT_DIR}/build/Release-static/bin/poe-eval-tool" ]; then
    echo "ERROR: poe-eval-tool not found"
    exit 1
fi
cp "${ROOT_DIR}/build/Release-static/bin/poe-eval-tool" "${eval_rel_dir_name}"
cp "${ROOT_DIR}/poe-eval-tool/README.md" "${eval_rel_dir_name}"
cp "${ROOT_DIR}/poe-eval-tool/poe-eval-tool.cfg.sample" "${eval_rel_dir_name}"
cp "${ROOT_DIR}/License.txt" "${eval_rel_dir_name}"
mkdir -p "${eval_rel_dir_name}/schemas"
cp "${ROOT_DIR}/poe-eval-tool/schemas/poe-eval-id-owner.schema.json" "${eval_rel_dir_name}/schemas"

# Set restrictive permissions: executable 0755, docs 0644
chmod 0755 "${eval_rel_dir_name}/poe-eval-tool"
chmod 0644 "${eval_rel_dir_name}/README.md" "${eval_rel_dir_name}/License.txt" \
    "${eval_rel_dir_name}/poe-eval-tool.cfg.sample" \
    "${eval_rel_dir_name}/schemas/poe-eval-id-owner.schema.json"

tar cvpzf "${eval_rel_dir_name}.tar.gz" "${eval_rel_dir_name}" --remove-files
rmdir "${eval_rel_dir_name}" 2>/dev/null || true

exit 0

