/*
 * Copyright (C) 2023-2025 Ligero, Inc.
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

#include <sstream>

#include <ligetron/ff/concepts.hpp>

namespace ligero::core::classic {

struct nothing_t {};
constexpr nothing_t nothing;

inline std::ostream& operator<<(std::ostream& os, nothing_t) { return os; }

template <ff::FiniteField Field, typename Randomness = nothing_t>
struct witness {
    using value_type      = Field;
    using randomness_type = Randomness;

    witness() : val_(), rand_() {}

    value_type& val() { return val_; }
    const value_type& val() const { return val_; }

    randomness_type& rand() { return rand_; }
    const randomness_type& rand() const { return rand_; }

    template <std::integral I>
    witness& operator=(I v) {
        val_ = v;
        return *this;
    }

    uint32_t get_u32() const noexcept {
        auto limbs = val_.export_limbs();
        return limbs[0];
    }

    uint64_t get_u64() const noexcept {
        auto limbs = val_.export_limbs();
        return (static_cast<uint64_t>(limbs[1]) << 32) |
               static_cast<uint64_t>(limbs[0]);
    }

    void reset() {
        val_.set_zero();
        if constexpr (requires { rand_.set_zero(); }) {
            rand_.set_zero();
        }
    }

    std::string to_string() const {
        std::stringstream ss;
        ss << "(witness)val=" << val_;
        if constexpr (requires { ss << rand_; }) {
            ss << ", rand=" << rand_;
        }
        return ss.str();
    }

protected:
    value_type val_;
    [[no_unique_address]]
    mutable randomness_type rand_;
};

} // namespace ligero::core::classic
