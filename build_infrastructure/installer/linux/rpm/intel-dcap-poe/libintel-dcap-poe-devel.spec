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
make DESTDIR=%{buildroot} LIBDIR=%{_lib} install

# filelist
find %{buildroot} -type f -o -type l | sed "s#^%{buildroot}##" > filelist
# own the directories created by this package
echo "%dir /usr/include/libintel-dcap-poe" >> filelist
echo "%dir %{_libdir}/cmake/libintel-dcap-poe" >> filelist

%files -f filelist

%define debug_package %{nil}

%changelog
*  @date@ Intel Confidential Computing Team <confidential.computing@intel.com> - @version@-1
- Release v1.28
	See https://github.com/intel/confidential-computing.tee.dcap.poe/releases/tag/v1.28 for full release notes.

- Key changes:
	1. Added support for CoRIM profiles encoded as CBOR URI tags while retaining
		 compatibility with legacy bare-string profiles, and accepted CoRIM kid
		 values in either protected or unprotected COSE headers.
	2. Centralized and hardened OpenSSL X.509 parsing, chain verification and RFC 3339
		 timestamp validation.
	3. Added ESP384 signature verification while retaining ES384 compatibility.

* Fri Jul 31 2026 Intel Confidential Computing Team <confidential.computing@intel.com> - 1.27.100.1-1
- Release v1.27
	See https://github.com/intel/confidential-computing.tee.dcap.poe/releases/tag/v1.27 for full release notes.

- Initial release of the Intel(R) Platform Ownership Endorsement Evaluator C++
	library development package, with RPM and DEB packaging.
