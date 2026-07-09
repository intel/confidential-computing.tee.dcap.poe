#!/usr/bin/env bash
#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#

set -euo pipefail

SCRIPT_DIR=$(dirname "$0")
ROOT_DIR="${SCRIPT_DIR}/../.."
LINUX_INSTALLER_COMMON_DIR="${ROOT_DIR}/common"
LINUX_INSTALLER_COMMON_POE_LIB_DIR="${LINUX_INSTALLER_COMMON_DIR}/intel-dcap-poe"

POE_LIB_INPUT_VERSION=${1:-"9.9.9.9"}
export POE_LIB_VERSION=${POE_LIB_INPUT_VERSION}

# RPM Version: field forbids hyphens; replace with tildes (pre-release convention).
RPM_VERSION=$(echo "${POE_LIB_INPUT_VERSION}" | tr '-' '~')

source ${LINUX_INSTALLER_COMMON_POE_LIB_DIR}/installConfig
RPM_PACKAGE_NAME=libintel-dcap-poe-devel
RPM_BUILD_FOLDER=${RPM_PACKAGE_NAME}-${POE_LIB_INPUT_VERSION}
# Source tarball name must match Source0: %{name}-%{version}.tar.gz in the spec.
RPM_SOURCE_NAME="${RPM_PACKAGE_NAME}-${RPM_VERSION}"

main() {
    pre_build
    update_spec
    create_upstream_tarball
    build_rpm_package
    post_build
}

pre_build() {
    rm -fR ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}
    mkdir -p ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
    cp -f ${SCRIPT_DIR}/${RPM_PACKAGE_NAME}.spec ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}/SPECS
}

post_build() {
        RPMS=$(find ${SCRIPT_DIR}/${RPM_BUILD_FOLDER} -name "*.rpm" 2> /dev/null)
        [ -z "${RPMS}" ] || cp ${RPMS} ${SCRIPT_DIR}
        rm -fR ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}
}

update_spec() {
        pushd ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}
    sed -i "s#@version@#${RPM_VERSION}#" SPECS/${RPM_PACKAGE_NAME}.spec
    sed -i "s#@date@#$(date +'%a %b %d %Y')#" SPECS/${RPM_PACKAGE_NAME}.spec
    popd
}

create_upstream_tarball() {
    ${LINUX_INSTALLER_COMMON_POE_LIB_DIR}/createTarball.sh

    tar -xvf ${LINUX_INSTALLER_COMMON_POE_LIB_DIR}/output/${TARBALL_NAME} -C ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}/SOURCES
    pushd ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}/SOURCES
    tar -zcvf ${RPM_SOURCE_NAME}$(echo ${TARBALL_NAME}|awk -F'.' '{print "."$(NF-1)"."$(NF)}') *
    popd
}

build_rpm_package() {
    pushd ${SCRIPT_DIR}/${RPM_BUILD_FOLDER}
    rpmbuild --define="_topdir `pwd`" -bb SPECS/${RPM_PACKAGE_NAME}.spec
    popd
}

main $@
