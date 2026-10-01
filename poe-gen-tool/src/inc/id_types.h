/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <array>
#include <cstddef>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace intel::dcap::poe::gen {

namespace detail {

struct PlatformInstanceIdTraits {
    inline static constexpr std::array<std::size_t, 2> allowed_sizes{16, 32};
    inline static constexpr std::string_view label = "platform instance ID";
};

struct DeviceIdTraits {
    inline static constexpr std::array<std::size_t, 1> allowed_sizes{16};
    inline static constexpr std::string_view label = "device ID";
};

struct KeyIdTraits {
    inline static constexpr std::array<std::size_t, 1> allowed_sizes{48};
    inline static constexpr std::string_view label = "kid";
};

}  // namespace detail

template <typename Traits>
class HexId {
public:
    static HexId parse(std::string_view text);
    static HexId from_bytes(std::span<const std::byte> bytes);

    [[nodiscard]] std::string_view text() const & noexcept { return text_; }
    [[nodiscard]] std::string_view text() const && = delete;
    [[nodiscard]] std::span<const std::byte> bytes() const & noexcept { return bytes_; }
    [[nodiscard]] std::span<const std::byte> bytes() const && = delete;
    operator std::span<const std::byte>() const & noexcept { return bytes(); }
    operator std::span<const std::byte>() const && = delete;
    [[nodiscard]] std::size_t size() const noexcept { return bytes_.size(); }

    friend bool operator==(const HexId& lhs, const HexId& rhs) {
        return lhs.bytes_ == rhs.bytes_;
    }

private:
    explicit HexId(std::vector<std::byte> bytes);

    std::vector<std::byte> bytes_;
    std::string text_;
};

using PlatformInstanceId = HexId<detail::PlatformInstanceIdTraits>;
using DeviceId           = HexId<detail::DeviceIdTraits>;
using KeyId              = HexId<detail::KeyIdTraits>;

template <typename Traits>
std::ostream& operator<<(std::ostream& out, const HexId<Traits>& id) {
    return out << id.text();
}

}  // namespace intel::dcap::poe::gen
