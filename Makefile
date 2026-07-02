#
# Copyright(c) 2025-2026 Intel Corporation
#
# SPDX-License-Identifier: BSD-3-Clause
#

ifeq ($(DEBUG),1)
    CMAKE_BUILD_TYPE := Debug
else ifeq ($(RELEASE),1)
    CMAKE_BUILD_TYPE := Release
else
    CMAKE_BUILD_TYPE ?= Release
endif

# Single source of truth for the default version used by both CMake and
# packaging scripts. When POE_VERSION is provided by the caller (e.g. CI),
# that value is used instead.
POE_DEFAULT_VERSION := 9.9.9.9-dev
POE_GEN_TOOL_VERSION ?= $(if $(POE_VERSION),$(POE_VERSION),$(POE_DEFAULT_VERSION))

CMAKE_POE_VERSION_FLAG = -DPOE_VERSION=$(POE_GEN_TOOL_VERSION)

.PHONY: build poe-gen-tool
build: poe-gen-tool

poe-gen-tool:
	@cmake -S poe-gen-tool -B poe-gen-tool/build -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
		-DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) \
		$(CMAKE_POE_VERSION_FLAG) \
		-DBUILD_TESTS=ON || { echo "CMake configure failed!"; exit 1; }
	@cmake --build poe-gen-tool/build || { echo "Build failed!"; exit 1; }

.PHONY: test test-poe-gen-tool
test: test-poe-gen-tool

test-poe-gen-tool: poe-gen-tool
	@cd poe-gen-tool/build && ctest --output-on-failure || { echo "Tests failed!"; exit 1; }

# Code coverage (gcov/lcov). Components are auto-discovered from poe-*-tool dirs.
COVERAGE_COMPONENTS := $(patsubst %/CMakeLists.txt,%,$(wildcard poe-*-tool/CMakeLists.txt))
COVERAGE_DIR        := build-coverage
COVERAGE_OUT_DIR    := $(COVERAGE_DIR)/coverage
COVERAGE_INFO       := $(COVERAGE_DIR)/coverage.info

LCOV_VERSION_MAJOR  := $(shell lcov --version 2>/dev/null | sed -nE 's/.*version ([0-9]+).*/\1/p')
LCOV_CAPTURE_IGNORE := gcov
LCOV_RC             := --rc lcov_branch_coverage=1
ifeq ($(shell test "$(LCOV_VERSION_MAJOR)" -ge 2 2>/dev/null && echo y),y)
# lcov 2.x: ignore the new "mismatch" category and disable derive_function_end_line,
# which otherwise produces bogus per-function rates with gcc-13.
LCOV_CAPTURE_IGNORE := gcov,mismatch
LCOV_RC             := $(LCOV_RC) --rc derive_function_end_line=0
endif

.PHONY: coverage
coverage:
	@command -v lcov >/dev/null 2>&1 || { echo "lcov is required for 'make coverage'"; exit 1; }
	@command -v genhtml >/dev/null 2>&1 || { echo "genhtml is required for 'make coverage'"; exit 1; }
	@test -n "$(strip $(COVERAGE_COMPONENTS))" || { echo "No 'poe-*-tool' component with a CMakeLists.txt found"; exit 1; }
	@rm -rf $(COVERAGE_DIR) && mkdir -p $(COVERAGE_DIR)
	@for comp in $(COVERAGE_COMPONENTS); do \
		echo "==> Coverage build: $$comp"; \
		cmake -S $$comp -B $$comp/build-coverage -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
			-DCMAKE_BUILD_TYPE=Debug -DENABLE_COVERAGE=ON \
			$(CMAKE_POE_VERSION_FLAG) -DBUILD_TESTS=ON \
			|| { echo "CMake configure failed for $$comp!"; exit 1; }; \
		cmake --build $$comp/build-coverage || { echo "Coverage build failed for $$comp!"; exit 1; }; \
		( cd $$comp/build-coverage && ctest --output-on-failure ) || { echo "Tests failed for $$comp!"; exit 1; }; \
		lcov --capture --directory $$comp/build-coverage \
			$(LCOV_RC) \
			--output-file $(COVERAGE_DIR)/$$comp.info \
			--ignore-errors $(LCOV_CAPTURE_IGNORE) || { echo "lcov capture failed for $$comp!"; exit 1; }; \
		lcov --remove $(COVERAGE_DIR)/$$comp.info '/usr/*' '*/_deps/*' '*/test/*' \
			$(LCOV_RC) \
			--output-file $(COVERAGE_DIR)/$$comp.info || { echo "lcov remove failed for $$comp!"; exit 1; }; \
	done
	@lcov $(foreach comp,$(COVERAGE_COMPONENTS),--add-tracefile $(COVERAGE_DIR)/$(comp).info) \
		$(LCOV_RC) \
		--output-file $(COVERAGE_INFO) || { echo "Merging coverage traces failed!"; exit 1; }
	@mkdir -p $(COVERAGE_OUT_DIR)
	@genhtml $(COVERAGE_INFO) \
		--rc genhtml_branch_coverage=1 \
		--output-directory $(COVERAGE_OUT_DIR) --ignore-errors source
	@cp $(COVERAGE_INFO) $(COVERAGE_OUT_DIR)/coverage.info
	@lcov --summary $(LCOV_RC) $(COVERAGE_INFO)
	@echo "Coverage report: $(COVERAGE_OUT_DIR)/index.html"


.PHONY: deb
deb: deb_poe-gen-tool

.PHONY: rpm
rpm: rpm_poe-gen-tool

.PHONY: standalone_packages
standalone_packages: standalone_poe-gen-tool

.PHONY: deb_poe-gen-tool
deb_poe-gen-tool: poe-gen-tool
	./build_infrastructure/installer/linux/deb/intel-tee-poe-gen-tool/build.sh $(POE_GEN_TOOL_VERSION)

.PHONY: rpm_poe-gen-tool
rpm_poe-gen-tool: poe-gen-tool
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-gen-tool/build.sh $(POE_GEN_TOOL_VERSION)

.PHONY: standalone_poe-gen-tool
standalone_poe-gen-tool: poe-gen-tool
	./build_infrastructure/installer/linux/gen_release.sh $(POE_GEN_TOOL_VERSION)


.PHONY: clean clean_poe-gen-tool
clean: clean_poe-gen-tool
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-gen-tool/clean.sh
	./build_infrastructure/installer/linux/deb/intel-tee-poe-gen-tool/clean.sh
	@echo " Clean completed."

clean_poe-gen-tool:
	@echo " Cleaning poe-gen-tool build directory..."
	@if [ -d "poe-gen-tool/build" ]; then \
		cmake --build poe-gen-tool/build --target clean || { echo "Clean failed!"; exit 1; }; \
	else \
		echo " Build directory not found. Skipping clean."; \
	fi


.PHONY: distclean
distclean: clean
	@echo "🧹 Removing CMake cache and generated files..."
	@rm -rf $(COVERAGE_DIR)
	@for comp in $(COVERAGE_COMPONENTS); do \
		echo " Removing $$comp build trees..."; \
		rm -rf $$comp/build $$comp/build-coverage; \
	done
	@echo " Distclean completed!"


	