#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#
#

include installConfig

# The staged tree mirrors the target filesystem rooted at ./usr, so it is
# copied verbatim under DESTDIR. The tarball always stages the library, its
# pkg-config file and its CMake package configuration under usr/lib; LIBDIR
# relocates them to the library directory the distribution actually uses --
# Debian keeps 64-bit libraries in lib, RPM-based distributions expect lib64 on
# most architectures and the spec passes its own %{_lib} in.
LIBDIR ?= lib

DEST=$(shell readlink -m $(DESTDIR))
PKGCONFIG_FILE=$(DEST)/usr/$(LIBDIR)/pkgconfig/libintel-dcap-poe-cxx.pc

.PHONY: default install

default:

install:
	install -d $(DEST)
	cp -r usr $(DEST)/
	@# Relocate to the distribution's library directory when it is not lib.
	if [ "$(LIBDIR)" != "lib" ]; then mv $(DEST)/usr/lib $(DEST)/usr/$(LIBDIR); fi
	@# Normalize the pkg-config prefix to the final install location.
	sed -i -E 's#^prefix=.*#prefix=/usr#; s#^libdir=.*#libdir=$${prefix}/$(LIBDIR)#; s#^includedir=.*#includedir=$${prefix}/include#' $(PKGCONFIG_FILE)
	find $(DEST)/usr -type f -exec chmod 0644 {} +
	find $(DEST)/usr -type d -exec chmod 0755 {} +
