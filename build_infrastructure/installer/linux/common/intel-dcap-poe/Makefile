#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#
#

include installConfig

# The staged tree mirrors the target filesystem rooted at ./usr, so it is
# copied verbatim under DESTDIR. The library, headers, pkg-config file and
# CMake package configuration are installed to a distribution-neutral /usr/lib
# so the .pc and CMake config are identical on every distribution.

DEST=$(shell readlink -m $(DESTDIR))
PKGCONFIG_FILE=$(DEST)/usr/lib/pkgconfig/libintel-dcap-poe-cxx.pc

.PHONY: default install

default:

install:
	install -d $(DEST)
	cp -r usr $(DEST)/
	@# Normalize the pkg-config prefix to the final install location.
	sed -i -E 's#^prefix=.*#prefix=/usr#; s#^libdir=.*#libdir=$${prefix}/lib#; s#^includedir=.*#includedir=$${prefix}/include#' $(PKGCONFIG_FILE)
	find $(DEST)/usr -type f -exec chmod 0644 {} +
	find $(DEST)/usr -type d -exec chmod 0755 {} +
