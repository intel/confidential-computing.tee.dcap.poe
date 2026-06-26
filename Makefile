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

# Code coverage (gcov/lcov). Builds an instrumented tree in a dedicated
# directory so the published Release artifacts in poe-gen-tool/build are never
# touched, runs the unit tests, and emits an lcov HTML + .info report under
# $(COVERAGE_OUT_DIR). Requires lcov/genhtml on PATH (CI installs them).
COVERAGE_BUILD_DIR := poe-gen-tool/build-coverage
COVERAGE_OUT_DIR   := $(COVERAGE_BUILD_DIR)/coverage

.PHONY: coverage
coverage:
	@command -v lcov >/dev/null 2>&1 || { echo "lcov is required for 'make coverage'"; exit 1; }
	@command -v genhtml >/dev/null 2>&1 || { echo "genhtml is required for 'make coverage'"; exit 1; }
	@cmake -S poe-gen-tool -B $(COVERAGE_BUILD_DIR) -DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
		-DCMAKE_BUILD_TYPE=Debug -DENABLE_COVERAGE=ON \
		$(CMAKE_POE_VERSION_FLAG) \
		-DBUILD_TESTS=ON || { echo "CMake configure failed!"; exit 1; }
	@cmake --build $(COVERAGE_BUILD_DIR) || { echo "Coverage build failed!"; exit 1; }
	@cd $(COVERAGE_BUILD_DIR) && ctest --output-on-failure || { echo "Tests failed!"; exit 1; }
	@lcov --capture --directory $(COVERAGE_BUILD_DIR) \
		--rc lcov_branch_coverage=1 \
		--output-file $(COVERAGE_BUILD_DIR)/coverage.info \
		--ignore-errors gcov
	@lcov --remove $(COVERAGE_BUILD_DIR)/coverage.info '/usr/*' '*/_deps/*' '*/test/*' \
		--rc lcov_branch_coverage=1 \
		--output-file $(COVERAGE_BUILD_DIR)/coverage.info
	@mkdir -p $(COVERAGE_OUT_DIR)
	@genhtml $(COVERAGE_BUILD_DIR)/coverage.info \
		--rc genhtml_branch_coverage=1 \
		--output-directory $(COVERAGE_OUT_DIR) --ignore-errors source
	@cp $(COVERAGE_BUILD_DIR)/coverage.info $(COVERAGE_OUT_DIR)/coverage.info
	@lcov --list --rc lcov_branch_coverage=1 $(COVERAGE_BUILD_DIR)/coverage.info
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
	@cd poe-gen-tool && \
	rm -rf build build-coverage && \
	echo " Distclean completed!"|| \
	{ echo "Distclean failed!"; exit 1; }


	