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
#include <vector>

#include <ligetron/core/preprocessing/monomial.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/util/resource_ptr.hpp>

namespace ligero::core::preprocessing {

template <ff::FiniteField Field>
struct instance {
    using value_type = Field;

    instance() : val_() {}

    value_type& val() { return val_; }
    const value_type& val() const { return val_; }

    template <std::integral I>
    instance& operator=(I v) {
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

    void reset() { val_.set_zero(); }

    std::string to_string() const {
        std::stringstream ss;
        ss << "(witness)val=" << val_;
        return ss.str();
    }

protected:
    value_type val_;
};

template <ff::FiniteField Field,
          typename Randomness = zero_monomial,
          typename RandomnessPtr = util::resource_ptr<Randomness>>
struct witness : instance<Field> {
    using base_type = instance<Field>;

    using randomness_item_type = Randomness;
    using randomness_ptr = RandomnessPtr;
    using randomness_vector = std::vector<randomness_ptr>;

    using base_type::operator=;

    witness() = default;

    randomness_vector& rand() { return rand_; }
    const randomness_vector& rand() const { return rand_; }

    void reset() {
        base_type::reset();
        rand_.clear();
    }

    std::string to_string() const {
        std::stringstream ss;
        ss << base_type::to_string() << ", rand= ";
        if constexpr (requires(const randomness_item_type& r) { ss << r; }) {
            ss << "{ ";
            for (const auto& p : rand_) {
                ss << "{" << *p << "}";
            }
            ss << " }";
        }
        return ss.str();
    }

protected:
    randomness_vector rand_;
};

} // namespace ligero::core::preprocessing
