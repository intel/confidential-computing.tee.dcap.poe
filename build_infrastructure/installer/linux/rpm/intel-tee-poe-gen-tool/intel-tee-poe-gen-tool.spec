#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#

%define _install_path @install_path@
%define _tool_name poe-gen-tool

Name:           intel-tee-poe-gen-tool
Provides:       poe-gen-tool
Version:        @version@
Release:        1%{?dist}
Summary:        Intel(R) Platform Ownership Endorsement(POE) Tool 
Group:          Development/System
Recommends:     intel-tee-poe-eval-tool

License:        BSD License
URL:            https://github.com/intel/confidential-computing.tee.dcap.poe
Source0:        %{name}-%{version}.tar.gz


%description
This tool is used to collect the platform instance ID, then to generate the platform ownership endorsement

%prep
%setup -qc

%install
make DESTDIR=%{buildroot} install

# filelist (exclude the /etc conffile; listed explicitly as %config below)
find %{buildroot} -type f -o -type l | sed "s#^%{buildroot}##" | grep -v '^/etc/' > filelist
# add directories you explicitly own (esp. /opt/intel/...)
echo "%dir %{_install_path}" >> filelist

%files -f filelist
%dir %{_sysconfdir}/opt/intel
%dir %{_sysconfdir}/opt/intel/%{_tool_name}
%config(noreplace) %{_sysconfdir}/opt/intel/%{_tool_name}/%{_tool_name}.cfg

%define debug_package %{nil}

%posttrans
################################################################################
# Set up platform ownership endorsment tool                                         #
################################################################################

# Verify the target binary exists before creating symlink
if [ ! -f %{_install_path}/%{_tool_name} ]; then
    echo "ERROR: %{_install_path}/%{_tool_name} not found." >&2
    exit 6
fi

# Install the PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL 
ln -s -f %{_install_path}/%{_tool_name} %{_bindir}/%{_tool_name}
retval=$?

if test $retval -ne 0; then
    echo "ERROR: failed to create symlink for %{_tool_name}." >&2
    exit 6
fi

# Earlier releases linked the tool into /usr/local/bin, which the package never
# owned, so an upgrade leaves it behind and PATH keeps resolving the tool from
# there. Drop it, but only while it still is our own symlink.
if [ -L /usr/local/bin/%{_tool_name} ] &&
   [ "$(readlink /usr/local/bin/%{_tool_name})" = "%{_install_path}/%{_tool_name}" ]; then
    rm -f /usr/local/bin/%{_tool_name}
fi

printf 'Installation succeed!\n'

%postun

# Only perform cleanup on package erase (arg 0), not on upgrade
if [ "$1" -eq 0 ]; then

# Removing PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL soft link file
rm -f %{_bindir}/%{_tool_name}

    printf 'Uninstallation succeed!\n'
fi

%changelog
*  @date@ Intel Confidential Computing Team <confidential.computing@intel.com> - @version@-1
- Release v1.28
  See https://github.com/intel/confidential-computing.tee.dcap.poe/releases/tag/v1.28 for full release notes.

- Key changes:
  1. Added device-ID verification, including PCM parsing and source
      authenticity validation, as a command.
  2. Added file-backed and sandboxed script-backed device-ID providers and
      serialization of annotated platform identifiers.
  3. Updated the PoE CoRIM schema and generated PoE CoRIMs with ESP384.
  4. Improved print output with parsed PCM fields and certificate subjects.

* Fri Jul 31 2026 Intel Confidential Computing Team <confidential.computing@intel.com> - 1.27.100.1-1
- Release v1.27
  See https://github.com/intel/confidential-computing.tee.dcap.poe/releases/tag/v1.27 for full release notes.

- Initial release of the Intel(R) Platform Ownership Endorsement Generator
    tool, with RPM and DEB packaging.
