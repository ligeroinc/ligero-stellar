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

#include <cassert>
#include <format>

#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ff/concepts.hpp>
#include <util/log.hpp>

namespace ligero {
namespace ntt {

template <typename Field>
struct root_of_unity {
    using field_type = Field;

    constexpr root_of_unity() : root_(), order_log2_(0) {}
    constexpr root_of_unity(field_type root, uint32_t order_log2)
        : root_(std::move(root)), order_log2_(order_log2) {
        assert(order_log2 > 0);
    }

    field_type& data() { return root_; }
    const field_type& data() const { return root_; }

    uint64_t order() const {
        assert(order_log2_ >= 0 && order_log2_ < 64);
        return 1ull << order_log2_;
    }

    uint32_t order_log2() const { return order_log2_; }

    field_type pow_2exp(uint32_t exp) const {
        if (exp > order_log2_) {
            LIGERO_LOG_WARNING << std::format(
                "{}: wrap requested 2^{} around max supported order 2^{}", __func__, exp,
                order_log2_);
            exp = exp % order_log2_;
        }

        field_type pow;
        field_type::powm_ui(pow, root_, 1ull << exp);
        return pow;
    }

    root_of_unity inverse() const {
        field_type inv;
        field_type::inv(inv, root_);
        return root_of_unity(std::move(inv), order_log2_); 
    }

private:
    field_type root_;
    uint32_t order_log2_;
};

} // namespace ntt

namespace ff::bn254 {

extern const ntt::root_of_unity<bn254fr> message_root;
extern const ntt::root_of_unity<bn254fr> codeword_root;

} // namespace ff::bn254

} // namespace ligero
