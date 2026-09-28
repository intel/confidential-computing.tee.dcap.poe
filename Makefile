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
POE_VERSION ?= $(POE_DEFAULT_VERSION)

# Compile-time default config paths baked into each binary. Empty = portable
# (config resolved next to the executable). Packaging targets override these with
# the installed conffiles path under /etc/opt.
POE_GEN_TOOL_DEFAULT_CONFIG  ?=
POE_EVAL_TOOL_DEFAULT_CONFIG ?=
# These must mirror the installed layout: /etc + the tool's /opt install dir
# (see ETC_BASE in build_infrastructure/installer/linux/common/*/Makefile).
POE_GEN_TOOL_CONFIG_PATH  := /etc/opt/intel/poe-gen-tool/poe-gen-tool.cfg
POE_EVAL_TOOL_CONFIG_PATH := /etc/opt/intel/poe-eval-tool/poe-eval-tool.cfg

BUILD_DIR  := build/$(CMAKE_BUILD_TYPE)
COVERAGE_DIR := build-coverage

# Number of parallel build jobs and test jobs. Defaults to the number of CPUs.
# e.g. `make build PARALLEL=4` or `make test PARALLEL=4`.
PARALLEL ?= $(shell nproc 2>/dev/null || echo 4)
COVERAGE_OUT_DIR := $(COVERAGE_DIR)/coverage
COVERAGE_INFO := $(COVERAGE_DIR)/coverage.info

# lcov 2.x support (same as legacy)
LCOV_VERSION_MAJOR  := $(shell lcov --version 2>/dev/null | sed -nE 's/.*version ([0-9]+).*/\1/p')
LCOV_CAPTURE_IGNORE := gcov
LCOV_REMOVE_IGNORE  := gcov
LCOV_RC             := --rc lcov_branch_coverage=1
ifeq ($(shell test "$(LCOV_VERSION_MAJOR)" -ge 2 2>/dev/null && echo y),y)
# lcov 2.x: ignore the new "mismatch" category and disable derive_function_end_line,
# which otherwise produces bogus per-function rates with gcc-13.
LCOV_CAPTURE_IGNORE := gcov,mismatch
# lcov 2.x treats a --remove pattern matching zero files as a fatal "unused"
# error rather than a no-op; ignore it so an exclude pattern that legitimately
# matches nothing on a given platform doesn't fail the whole build.
LCOV_REMOVE_IGNORE  := gcov,unused
LCOV_RC             := $(LCOV_RC) --rc derive_function_end_line=0
endif

.PHONY: build configure poe-shared poe-gen-tool poe-eval-lib poe-eval-tool install
build: configure
	@cmake --build $(BUILD_DIR) --parallel $(PARALLEL) || { echo "Build failed!"; exit 1; }

install: build
	@cmake --install $(BUILD_DIR) $(if $(PREFIX),--prefix $(PREFIX))

configure:
	@cmake -S . -B $(BUILD_DIR) \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
		-DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) \
		-DPOE_VERSION=$(POE_VERSION) \
		-DPOE_GEN_TOOL_DEFAULT_CONFIG=$(POE_GEN_TOOL_DEFAULT_CONFIG) \
		-DPOE_EVAL_TOOL_DEFAULT_CONFIG=$(POE_EVAL_TOOL_DEFAULT_CONFIG) \
		-DBUILD_TESTS=ON || { echo "CMake configure failed!"; exit 1; }

poe-shared: configure
	@cmake --build $(BUILD_DIR) --target PoeShared --parallel $(PARALLEL)

poe-gen-tool: configure
	@cmake --build $(BUILD_DIR) --target poe-gen-tool --parallel $(PARALLEL)

poe-eval-lib: configure
	@cmake --build $(BUILD_DIR) --target PoeEvalLibrary --target PoeEvalLibraryStatic --parallel $(PARALLEL)

poe-eval-tool: configure
	@cmake --build $(BUILD_DIR) --target poe-eval-tool --parallel $(PARALLEL)

# ----- Testing -----
.PHONY: test test_poe-shared test_poe-gen-tool test_poe-eval-lib test_poe-eval-tool
test: build
	@ctest --test-dir $(BUILD_DIR) --parallel $(PARALLEL) --output-on-failure || { echo "Tests failed!"; exit 1; }

test_poe-shared: configure
	@cmake --build $(BUILD_DIR) --target PoeSharedTests --parallel $(PARALLEL)
	@ctest --test-dir $(BUILD_DIR) -R "^PoeShared\." --parallel $(PARALLEL) --output-on-failure

test_poe-gen-tool: configure
	@cmake --build $(BUILD_DIR) --target PoeGenToolTests --parallel $(PARALLEL)
	@ctest --test-dir $(BUILD_DIR) -R "^PoeGenTool\." --parallel $(PARALLEL) --output-on-failure

test_poe-eval-lib: configure
	@cmake --build $(BUILD_DIR) --target PoeEvalLibraryTests --parallel $(PARALLEL)
	@ctest --test-dir $(BUILD_DIR) -R "^PoeEvalLibrary\." --parallel $(PARALLEL) --output-on-failure

test_poe-eval-tool: configure
	@cmake --build $(BUILD_DIR) --target PoeEvalToolTests --parallel $(PARALLEL)
	@ctest --test-dir $(BUILD_DIR) -R "^PoeEvalTool\." --parallel $(PARALLEL) --output-on-failure

# ----- Code Coverage -----
.PHONY: coverage
coverage:
	@command -v lcov >/dev/null 2>&1 || { echo "lcov is required for 'make coverage'"; exit 1; }
	@command -v genhtml >/dev/null 2>&1 || { echo "genhtml is required for 'make coverage'"; exit 1; }
	@rm -rf $(COVERAGE_DIR) && mkdir -p $(COVERAGE_DIR)
	@echo "==> Configuring coverage build"
	@cmake -S . -B $(COVERAGE_DIR) \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=1 \
		-DCMAKE_BUILD_TYPE=Debug \
		-DENABLE_COVERAGE=ON \
		-DPOE_VERSION=$(POE_VERSION) \
		-DBUILD_TESTS=ON || { echo "CMake configure failed for coverage!"; exit 1; }
	@echo "==> Building with coverage instrumentation"
	@cmake --build $(COVERAGE_DIR) --parallel $(PARALLEL) || { echo "Coverage build failed!"; exit 1; }
	@echo "==> Running tests"
	@ctest --test-dir $(COVERAGE_DIR) --output-on-failure || { echo "Tests failed during coverage run!"; exit 1; }
	@echo "==> Capturing coverage traces"
	@lcov --capture --directory $(COVERAGE_DIR) \
		$(LCOV_RC) \
		--output-file $(COVERAGE_INFO) \
		--ignore-errors $(LCOV_CAPTURE_IGNORE) || { echo "lcov capture failed!"; exit 1; }
	@lcov --remove $(COVERAGE_INFO) '/usr/*' '*/external/*' '*/test/*' \
		$(LCOV_RC) \
		--ignore-errors $(LCOV_REMOVE_IGNORE) \
		--output-file $(COVERAGE_INFO) || { echo "lcov remove failed!"; exit 1; }
	@mkdir -p $(COVERAGE_OUT_DIR)
	@genhtml $(COVERAGE_INFO) \
		--rc genhtml_branch_coverage=1 \
		--output-directory $(COVERAGE_OUT_DIR) --ignore-errors source
	@cp $(COVERAGE_INFO) $(COVERAGE_OUT_DIR)/coverage.info
	@lcov --summary $(LCOV_RC) $(COVERAGE_INFO)
	@echo "Coverage report: $(COVERAGE_OUT_DIR)/index.html"

# ----- Packaging -----
.PHONY: deb rpm standalone_packages package_build deb_poe-gen-tool rpm_poe-gen-tool deb_poe-eval-tool rpm_poe-eval-tool standalone_poe-gen-tool deb_intel-dcap-poe rpm_intel-dcap-poe
deb: deb_poe-gen-tool deb_poe-eval-tool deb_intel-dcap-poe
rpm: rpm_poe-gen-tool rpm_poe-eval-tool rpm_intel-dcap-poe

# Build all package inputs once.
package_build:
	@$(MAKE) build RELEASE=1 \
		POE_GEN_TOOL_DEFAULT_CONFIG=$(POE_GEN_TOOL_CONFIG_PATH) \
		POE_EVAL_TOOL_DEFAULT_CONFIG=$(POE_EVAL_TOOL_CONFIG_PATH)

deb_poe-gen-tool: package_build
	./build_infrastructure/installer/linux/deb/intel-tee-poe-gen-tool/build.sh $(POE_VERSION)

rpm_poe-gen-tool: package_build
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-gen-tool/build.sh $(POE_VERSION)

deb_poe-eval-tool: package_build
	./build_infrastructure/installer/linux/deb/intel-tee-poe-eval-tool/build.sh $(POE_VERSION)

rpm_poe-eval-tool: package_build
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-eval-tool/build.sh $(POE_VERSION)

standalone_packages:
	./build_infrastructure/installer/linux/gen_release.sh $(POE_VERSION)

# eval library (intel-dcap-poe) dev packages
deb_intel-dcap-poe: package_build
	./build_infrastructure/installer/linux/deb/intel-dcap-poe/build.sh $(POE_VERSION)

rpm_intel-dcap-poe: package_build
	./build_infrastructure/installer/linux/rpm/intel-dcap-poe/build.sh $(POE_VERSION)

# ----- Cleaning -----
.PHONY: clean distclean
clean:
	@if [ -d "$(BUILD_DIR)" ]; then \
		cmake --build $(BUILD_DIR) --target clean || true; \
	fi
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-gen-tool/clean.sh
	./build_infrastructure/installer/linux/deb/intel-tee-poe-gen-tool/clean.sh
	./build_infrastructure/installer/linux/rpm/intel-tee-poe-eval-tool/clean.sh
	./build_infrastructure/installer/linux/deb/intel-tee-poe-eval-tool/clean.sh
	./build_infrastructure/installer/linux/rpm/intel-dcap-poe/clean.sh
	./build_infrastructure/installer/linux/deb/intel-dcap-poe/clean.sh
	@echo "Clean completed."

.PHONY: distclean
distclean:
	@echo "Removing CMake cache and generated files..."
	@rm -rf build build-coverage
	@echo " Distclean completed!"
