/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "scoped_env_var.h"
#include "format.h"

#include <cerrno>
#include <cstdlib>
#include <stdexcept>
#include <system_error>

namespace intel::dcap::poe::test {

namespace {

void validate_string(std::string_view value, const char* description) {
    if (value.find('\0') != std::string_view::npos) {
        throw std::invalid_argument(shared::format("ScopedEnvVar: {} contains an invalid character", description));
    }
}

void validate_name(std::string_view name) {
    if (name.empty()) {
        throw std::invalid_argument("ScopedEnvVar: environment variable name must not be empty");
    }

    if (name.find('=') != std::string_view::npos) {
        throw std::invalid_argument("ScopedEnvVar: environment variable name contains an invalid character");
    }

    validate_string(name, "environment variable name");
}

void throw_environment_error(const char* operation) {
    const int error = errno;
    throw std::system_error(error, std::generic_category(), operation);
}

}  // namespace

ScopedEnvVar::ScopedEnvVar(std::string_view name, std::optional<std::string_view> value) : name_(name) {
    validate_name(name);

    if (value.has_value()) {
        validate_string(*value, "environment variable value");
    }

    if (const char* current = std::getenv(name_.c_str())) {
        old_value_ = std::string(current);
    }

    if (value.has_value()) {
        // POSIX setenv takes a NULL-terminated string, so copy the view to preserve its length.
        const std::string value_copy(*value);
        if (::setenv(name_.c_str(), value_copy.c_str(), /*overwrite=*/1) != 0) {
            throw_environment_error("ScopedEnvVar: setenv failed");
        }
    } else if (::unsetenv(name_.c_str()) != 0) {
        throw_environment_error("ScopedEnvVar: unsetenv failed");
    }
}

ScopedEnvVar::~ScopedEnvVar() noexcept {
    if (old_value_.has_value()) {
        (void)::setenv(name_.c_str(), old_value_->c_str(), /*overwrite=*/1);
        return;
    }

    (void)::unsetenv(name_.c_str());
}

}  // namespace intel::dcap::poe::test
