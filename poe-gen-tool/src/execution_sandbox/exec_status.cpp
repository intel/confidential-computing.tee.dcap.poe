/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "exec_status.h"

#include "execution_sandbox.h"
#include "format.h"
#include "sandbox_utils.h"

#include <cerrno>
#include <cstring>
#include <poll.h>
#include <span>
#include <string>
#include <system_error>
#include <utility>

#include <sys/types.h>
#include <unistd.h>

namespace intel::dcap::poe::gen::detail {

namespace {

std::optional<ExecFailure> decode_failure(std::span<const std::byte> bytes) {
    if (bytes.empty()) return std::nullopt;

    const auto group_status = std::to_integer<unsigned char>(bytes.front());
    if (group_status > 1) {
        throw SandboxError("sandbox exec-status pipe contained invalid process-group metadata");
    }
    bytes = bytes.subspan(1);

    int error;
    if (bytes.size() < sizeof(error)) return std::nullopt;
    std::memcpy(&error, bytes.data(), sizeof(error));
    bytes = bytes.subspan(sizeof(error));

    if (bytes.empty()) return std::nullopt;
    const auto* operation = reinterpret_cast<const char*>(bytes.data());
    const auto length     = ::strnlen(operation, bytes.size());
    if (length == bytes.size()) return std::nullopt;
    if (length == 0) {
        throw SandboxError("sandbox exec-status pipe contained an empty child error message");
    }

    ExecFailure failure{};
    failure.group_established = group_status == 1;
    failure.error_message     = shared::format("sandbox {} failed: {} (errno {})", std::string(operation, length),
                                               std::error_code{error, std::generic_category()}.message(), error);
    return failure;
}

}  // namespace

ExecStatus::ExecStatus(ScopedFd reader) noexcept : reader_(std::move(reader)) {}

ExecStatus::ExecStatus(ExecStatus&& other) noexcept
    : reader_(std::move(other.reader_)), failure_buffer_(other.failure_buffer_),
      bytes_read_(std::exchange(other.bytes_read_, 0)),
      cached_failure_(std::exchange(other.cached_failure_, std::nullopt)),
      exec_succeeded_(std::exchange(other.exec_succeeded_, false)) {}

int ExecStatus::fd() const noexcept {
    return reader_.get();
}

bool ExecStatus::group_established() const noexcept {
    return bytes_read_ != 0 && failure_buffer_[0] == '\1';
}

bool ExecStatus::exec_succeeded() const noexcept {
    return exec_succeeded_;
}

bool ExecStatus::report_group_status(int status_writer, bool group_established) noexcept {
    const char status_byte = group_established ? '\1' : '\0';
    const ssize_t result   = retry_on_eintr([&] { return ::write(status_writer, &status_byte, sizeof(status_byte)); });
    return result == static_cast<ssize_t>(sizeof(status_byte));
}

[[noreturn]] void ExecStatus::report_failure(int status_writer, const char* operation, int error) noexcept {
    // Native int representation is shared by the parent and its forked child.
    char message[EXEC_FAILURE_BUFFER_SIZE - 1];

    std::memcpy(message, &error, sizeof(error));

    const auto length = ::strnlen(operation, sizeof(message) - sizeof(error) - 1);
    std::memcpy(message + sizeof(error), operation, length);

    std::size_t message_size = sizeof(error) + length;
    message[message_size++]  = '\0';

    std::size_t written = 0;
    while (written < message_size) {
        const ssize_t result =
            retry_on_eintr([&] { return ::write(status_writer, message + written, message_size - written); });
        if (result <= 0) break;
        written += static_cast<std::size_t>(result);
    }
    ::_exit(127);
}

std::optional<ExecFailure> ExecStatus::advance(short revents) {
    if (cached_failure_) return cached_failure_;
    if (revents == 0) return std::nullopt;

    const int descriptor = reader_.get();
    if (descriptor < 0) {
        if (exec_succeeded_) return std::nullopt;
        throw SandboxError("sandbox exec-status stream is inactive before confirmation");
    }

    if ((revents & POLLNVAL) != 0) throw SandboxError("sandbox exec-status descriptor became invalid");
    if ((revents & (POLLIN | POLLHUP | POLLERR)) == 0) return std::nullopt;

    const ssize_t result =
        ::read(descriptor, failure_buffer_.data() + bytes_read_, failure_buffer_.size() - bytes_read_);

    if (result < 0) {
        const int error = errno;
        if (error == EINTR || error == EAGAIN || error == EWOULDBLOCK) return std::nullopt;
        throw_sandbox_errno("reading exec-status pipe", error);
    }

    if (result > 0) {
        bytes_read_ += static_cast<std::size_t>(result);

        // Remains std::nullopt if failure message not fully read
        cached_failure_ = decode_failure(std::as_bytes(std::span(failure_buffer_.begin(), bytes_read_)));
        if (!cached_failure_.has_value() && bytes_read_ == failure_buffer_.size())
            throw SandboxError("sandbox exec-status pipe contained an overlong child error message");

        return cached_failure_;
    }

    if (bytes_read_ == 1 && failure_buffer_[0] == '\1') {
        exec_succeeded_       = true;
        const int close_error = reader_.close();
        if (close_error != 0) throw_sandbox_errno("closing exec-status pipe", close_error);
        return std::nullopt;
    }

    if (bytes_read_ == 0) {
        throw SandboxError("sandbox exec-status pipe closed before process-group status");
    }

    throw SandboxError("sandbox exec-status pipe closed with a truncated child error message");
}

}  // namespace intel::dcap::poe::gen::detail
