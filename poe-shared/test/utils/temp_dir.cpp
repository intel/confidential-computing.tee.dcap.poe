/*
 * Copyright (C) 2026 Intel Corporation. All rights reserved.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "temp_dir.h"

#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <vector>

namespace intel::dcap::poe::test {

namespace {

std::filesystem::path make_unique_dir() {
    auto tmpl = (std::filesystem::temp_directory_path() / "poe_test_XXXXXX").string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');

    if (::mkdtemp(buf.data()) == nullptr) {
        throw std::runtime_error(std::string("TempDir: mkdtemp failed: ") + std::strerror(errno));
    }
    return std::filesystem::path(buf.data());
}

}  // namespace

TempDir::TempDir() : path_(make_unique_dir()) {}

TempDir::~TempDir() {
    if (!path_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
}

TempDir::TempDir(TempDir&& other) noexcept : path_(std::move(other.path_)) {
    other.path_.clear();
}

TempDir& TempDir::operator=(TempDir&& other) noexcept {
    if (this == &other) {
        return *this;
    }

    if (!path_.empty()) {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
    path_ = std::move(other.path_);
    other.path_.clear();

    return *this;
}

}  // namespace intel::dcap::poe::test
