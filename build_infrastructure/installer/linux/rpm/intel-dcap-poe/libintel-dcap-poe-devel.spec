#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#

Name:           libintel-dcap-poe-devel
Version:        @version@
Release:        1%{?dist}
Summary:        Intel(R) DCAP Platform Ownership Endorsement(POE) C++ library (development)
Group:          Development/Libraries

License:        BSD License
URL:            https://github.com/intel/confidential-computing.tee.dcap.poe
Source0:        %{name}-%{version}.tar.gz

Requires:       openssl-devel

%description
Development files for the Intel(R) DCAP Platform Ownership Endorsement C++
evaluation library: static archive, public header, pkg-config file and CMake
package configuration exposing the libintel-dcap-poe::cxx imported target.

%prep
%setup -qc

%install
make DESTDIR=%{buildroot} install

# filelist
find %{buildroot} -type f -o -type l | sed "s#^%{buildroot}##" > filelist
# own the directories created by this package. The common installer Makefile
# stages everything under a distribution-neutral /usr/lib (never %{_libdir}
# lib64), so these %dir paths are hardcoded to match the actual install layout.
echo "%dir /usr/include/libintel-dcap-poe" >> filelist
echo "%dir /usr/lib/cmake/libintel-dcap-poe" >> filelist

%files -f filelist

%define debug_package %{nil}

%changelog
*  @date@ Intel Confidential Computing Team <confidential.computing@intel.com> - @version@-1
- Initial Release
