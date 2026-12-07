/*
 * Copyright (C) 2023-2026 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstddef>
#include <span>
#include <string_view>

#include <zkp/hash.hpp>

namespace ligero::core::preprocessing {

// Usage: tr << domain("protocol")
//           << public_inputs
//           << domain("stage0")
//           << ...
template <typename Hasher>
struct transcript {
    using digest_type = typename Hasher::digest;

    struct domain {
        std::string_view data;
    };

    // Initialize the state to H(protocol header)
    explicit transcript(domain d) {
        Hasher h;
        h << d.data;
        state_ = h.flush_digest();
    }

    transcript& operator<<(domain d) {
        return (*this) << d.data;
    }

    // Invariant: every message updates state = H(state || message), preserving
    // message boundaries without imposing protocol policy on the transcript.
    template <typename T>
    transcript& operator<<(const T& v) {
        Hasher h;
        h << state_ << v;
        state_ = h.flush_digest();
        return *this;
    }

    std::span<const std::byte> state() const {
        return std::as_bytes(std::span{&state_, 1u});
    }

private:
    digest_type state_;
};

} // namespace ligero::core::preprocessing
