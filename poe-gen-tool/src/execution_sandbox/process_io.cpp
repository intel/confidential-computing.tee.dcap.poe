/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "process_io.h"

#include "execution_sandbox.h"
#include "no_sigpipe.h"
#include "sandbox_utils.h"

#include <algorithm>
#include <cerrno>
#include <optional>
#include <poll.h>
#include <span>
#include <stdexcept>
#include <string>
#include <sys/types.h>
#include <utility>
#include <unistd.h>

namespace intel::dcap::poe::gen::detail {

ProcessIo::ProcessIo(ScopedFd stdin_writer, ScopedFd stdout_reader, std::string input, std::size_t stdout_limit)
    : stdin_writer_(std::move(stdin_writer)), stdout_reader_(std::move(stdout_reader)), input_(std::move(input)),
      stdout_limit_(stdout_limit) {
    if (input_.empty()) {
        stdin_writer_.close();
        input_complete_ = true;
    }
}

int ProcessIo::stdin_fd() const noexcept {
    if (abandoned_) return -1;
    return stdin_writer_.get();
}

int ProcessIo::stdout_fd() const noexcept {
    if (abandoned_) return -1;
    return stdout_reader_.get();
}

void ProcessIo::advance_stdin(short revents) {
    if (revents == 0) return;
    if ((revents & POLLNVAL) != 0) throw SandboxError("sandbox stdin descriptor became invalid");
    if (abandoned_ || input_complete_) return;

    if ((revents & (POLLOUT | POLLERR | POLLHUP)) == 0) return;

    const int writer_fd = stdin_writer_.get();
    if (writer_fd < 0) throw SandboxError("sandbox stdin writer is inactive before input delivery");

    const std::size_t remaining = input_.size() - input_offset_;
    const std::span<const char> bytes(input_.data() + input_offset_, remaining);
    std::optional<std::size_t> written;
    try {
        written = write_without_sigpipe(writer_fd, bytes);
    } catch (...) {
        stdin_writer_.close();
        throw;
    }
    if (!written) return;

    input_offset_ += *written;
    if (input_offset_ == input_.size()) {
        stdin_writer_.close();
        input_complete_ = true;
    }
}

void ProcessIo::advance_stdout(short revents) {
    if (revents == 0) return;
    if ((revents & POLLNVAL) != 0) throw SandboxError("sandbox stdout descriptor became invalid");
    if (abandoned_ || stdout_eof_) return;

    if ((revents & (POLLIN | POLLERR | POLLHUP)) == 0) return;

    constexpr std::size_t READ_BUFFER_SIZE = 4096;
    char buffer[READ_BUFFER_SIZE];
    const std::size_t remaining = stdout_limit_ - output_.size();
    const std::size_t read_size = remaining < READ_BUFFER_SIZE ? remaining + 1 : READ_BUFFER_SIZE;
    const ssize_t read_count    = ::read(stdout_reader_.get(), buffer, read_size);

    if (read_count > 0) {
        const std::size_t bytes_read = static_cast<std::size_t>(read_count);
        const std::size_t accepted   = std::min(bytes_read, remaining);
        if (accepted != 0) output_.append(buffer, accepted);
        if (bytes_read > remaining) {
            throw SandboxError(std::string("sandbox stdout exceeded the ") + std::to_string(stdout_limit_) +
                               " byte limit");
        }
        return;
    }
    if (read_count == 0) {
        stdout_reader_.close();
        stdout_eof_ = true;
        return;
    }

    const int error = errno;
    if (error == EAGAIN || error == EWOULDBLOCK || error == EINTR) return;
    throw_sandbox_errno("reading child stdout", error);
}

bool ProcessIo::complete() const noexcept {
    return !abandoned_ && input_complete_ && input_offset_ == input_.size() && stdin_writer_.get() < 0 && stdout_eof_ &&
           stdout_reader_.get() < 0;
}

void ProcessIo::close() noexcept {
    abandoned_ = true;
    stdin_writer_.close();
    stdout_reader_.close();
}

std::string ProcessIo::take_output() && {
    if (output_taken_) throw std::logic_error("ProcessIo output has already been taken");
    if (!complete()) throw std::logic_error("ProcessIo output is not complete");

    output_taken_ = true;
    return std::move(output_);
}

}  // namespace intel::dcap::poe::gen::detail
