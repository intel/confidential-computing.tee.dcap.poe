/*
 * Copyright(c) 2026 Intel Corporation
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "id_types.h"

#include "format.h"
#include "utils.h"

#include <algorithm>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace intel::dcap::poe::gen {

namespace {

template <typename Traits>
[[nodiscard]] bool is_allowed_size(std::size_t size) noexcept {
    const auto& sizes = Traits::allowed_sizes;
    return std::any_of(sizes.begin(), sizes.end(), [size](std::size_t allowed) { return allowed == size; });
}

template <typename Traits>
[[nodiscard]] std::string allowed_sizes_text(bool hex_size) {
    const auto& sizes = Traits::allowed_sizes;

    std::ostringstream out;
    for (std::size_t index = 0; index < sizes.size(); ++index) {
        if (index != 0) out << " or ";
        out << (hex_size ? sizes[index] * 2 : sizes[index]);
    }

    return out.str();
}

}  // namespace

template <typename Traits>
HexId<Traits>::HexId(std::vector<std::byte> bytes) : bytes_(std::move(bytes)) {
    text_ = shared::bytes_to_hex(std::span<const std::byte>(bytes_), true);
}

template <typename Traits>
HexId<Traits> HexId<Traits>::parse(std::string_view text) {
    if (text.size() % 2 != 0 || !is_allowed_size<Traits>(text.size() / 2)) {
        throw std::invalid_argument(shared::format("{} must be {} hex characters; got {}", Traits::label,
                                                   allowed_sizes_text<Traits>(true), text.size()));
    }
    auto decoded = shared::decode_hex(text);
    if (!decoded.has_value()) {
        throw std::invalid_argument(shared::format("{} contains a non-hexadecimal character", Traits::label));
    }
    return HexId<Traits>(std::move(*decoded));
}

template <typename Traits>
HexId<Traits> HexId<Traits>::from_bytes(std::span<const std::byte> bytes) {
    if (!is_allowed_size<Traits>(bytes.size())) {
        throw std::invalid_argument(
            shared::format("{} must be {} bytes; got {}", Traits::label, allowed_sizes_text<Traits>(false),
                           bytes.size()));
    }
    return HexId<Traits>(std::vector<std::byte>(bytes.begin(), bytes.end()));
}

template class HexId<detail::PlatformInstanceIdTraits>;
template class HexId<detail::DeviceIdTraits>;
template class HexId<detail::KeyIdTraits>;

}  // namespace intel::dcap::poe::gen
