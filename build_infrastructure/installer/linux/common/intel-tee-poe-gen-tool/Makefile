#
#  Copyright(c) 2025-2026 Intel Corporation
#  SPDX-License-Identifier: BSD-3-Clause
#
#

include installConfig

PACKAGE_ROOT_FOLDER=pkgroot
PACKAGES=$(notdir $(wildcard $(PACKAGE_ROOT_FOLDER)/*))

INSTALL_BASE=$(DESTDIR)$(PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL_PACKAGE_PATH)/$(PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL_INSTALL_DIR_NAME)
# The config dir mirrors the install dir under /etc, i.e. /etc<install path>.
ETC_BASE=$(DESTDIR)/etc$(PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL_PACKAGE_PATH)/$(PLATFORM_OWNERSHIP_ENDORSEMENT_TOOL_INSTALL_DIR_NAME)

.PHONY: default install 

default:

install: $(PACKAGES)	
	cd $(shell readlink -m $(INSTALL_BASE)) 

$(PACKAGES):
	install -d $(shell readlink -m $(INSTALL_BASE)) 
	cp -r $(PACKAGE_ROOT_FOLDER)/$@/* $(INSTALL_BASE)
	@# Restrict permissions: binary executable 0755, regular files 0644, directories 0755
	find $(INSTALL_BASE) -type f -name 'poe-gen-tool' -exec chmod 0755 {} +
	find $(INSTALL_BASE) -type f ! -name 'poe-gen-tool' -exec chmod 0644 {} +
	find $(INSTALL_BASE) -type d -exec chmod 0755 {} +
	@# Install the default config as a conffile under /etc/opt (packaged path).
	install -d $(shell readlink -m $(ETC_BASE))
	install -m 0644 $(PACKAGE_ROOT_FOLDER)/$@/poe-gen-tool.cfg.sample $(ETC_BASE)/poe-gen-tool.cfg

