/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include "scoped_fd.h"

#include <cstddef>
#include <string>

namespace intel::dcap::poe::gen::detail {

// Owns only the parent-side stdin/stdout data endpoints and their byte
// buffers. It does not observe or terminate a child; the coordinator forwards
// poll results here and uses complete() independently of child lifetime.
class ProcessIo final {
public:
    ProcessIo(ScopedFd stdin_writer, ScopedFd stdout_reader, std::string input, std::size_t stdout_limit);

    ProcessIo(const ProcessIo&)            = delete;
    ProcessIo& operator=(const ProcessIo&) = delete;

    // Destruction relies on member RAII and does not invoke explicit abandonment.
    ~ProcessIo() noexcept = default;

    // Borrowed descriptors; -1 means the corresponding endpoint is inactive.
    [[nodiscard]] int stdin_fd() const noexcept;
    [[nodiscard]] int stdout_fd() const noexcept;

    void advance_stdin(short revents);
    void advance_stdout(short revents);

    // True only after all input was delivered and stdin closed, and stdout
    // reached true read EOF. Child lifetime is independent of this state.
    [[nodiscard]] bool complete() const noexcept;

    // Abandons I/O without child cleanup and never declares completion.
    void close() noexcept;

    // Requires true completion and may be called successfully only once.
    [[nodiscard]] std::string take_output() &&;

private:
    ScopedFd stdin_writer_;
    ScopedFd stdout_reader_;
    std::string input_;
    std::string output_;
    std::size_t stdout_limit_{0};
    std::size_t input_offset_{0};
    bool input_complete_{false};
    bool stdout_eof_{false};
    bool abandoned_{false};
    bool output_taken_{false};
};

}  // namespace intel::dcap::poe::gen::detail
