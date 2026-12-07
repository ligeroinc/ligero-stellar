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

#include <ligetron/ff/concepts.hpp>
#include <ligetron/ntt/radix2_context.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

#include <algorithm>
#include <ranges>
#include <vector>

namespace ligero::ntt {

template <ff::FiniteField Field>
struct reed_solomon {
    using field_type = Field;

    reed_solomon(const root_of_unity<field_type>& msg_root, uint32_t log2_k,
                 const root_of_unity<field_type>& code_root, uint32_t log2_n)
        : k_(size_t{1u} << log2_k), n_(size_t{1} << log2_n), msg_(msg_root, log2_k),
          code_(code_root, log2_n) {
        assert(n_ > k_);
    }

    void set_coset(const field_type& shift) {
        if (shift == field_type{}) throw std::invalid_argument("Zero encoding coset");
        shift_ = shift;
        field_type::inv(inverse_shift_, shift_);
    }
    const field_type& coset_shift() const { return shift_; }

    size_t message_size() const { return k_; }

    size_t codeword_size() const { return n_; }

    /** Checks that evaluations are a Reed-Solomon word of degree less than k. */
    bool is_codeword(std::span<const field_type> evaluations) const {
        return is_codeword(evaluations, k_);
    }

    /** Checks that evaluations are a codeword below the given degree bound. */
    bool is_codeword(std::span<const field_type> evaluations, size_t degree_bound) const {
        if (evaluations.size() < n_ || degree_bound > n_) {
            return false;
        }

        std::vector<field_type> coefficients(evaluations.begin(), evaluations.begin() + n_);
        code_.inverse(coefficients);
        return std::ranges::all_of(coefficients | std::views::drop(degree_bound),
                                   [](const field_type& coefficient) {
                                       return coefficient == field_type{0u};
                                   });
    }

    void inplace_encode(std::span<field_type> data) const {
        assert(data.size() >= n_);

        for (field_type& v : data.subspan(k_, n_ - k_)) {
            v.set_zero();
        }

        msg_.inverse(data.first(k_));
        scale(data.first(n_),shift_);
        code_.forward(data.first(n_));
    }

    // Encode an already interpolated polynomial, including degree < 2k masks.
    void encode_coefficients(std::span<field_type> data) const {
        assert(data.size() >= n_);
        scale(data.first(n_),shift_);
        code_.forward(data.first(n_));
    }

    void inplace_decode(std::span<field_type> data) const {
        assert(data.size() >= n_);

        code_.inverse(data.first(n_));
        scale(data.first(n_),inverse_shift_);

        // Assume n == 4k and polynomial degree < 2k
        assert(n_ == 4 * k_);
        for (size_t i : std::views::indices(k_)) {
            // Fold the high [k, 2k) into [0, k)
            data[i] += data[i + k_];
        }

        for (auto& v : data.subspan(k_, n_ - k_)) {
            v.set_zero();
        }

        msg_.forward(data.first(k_));
    }

private:
    static void scale(std::span<field_type> data,const field_type& shift) {
        if (shift == field_type{1u}) return;
        field_type power{1u};
        for (auto& value:data) { value *= power; power *= shift; }
    }
    field_type shift_{1u},inverse_shift_{1u};
    size_t k_, n_;
    radix2_context<field_type> msg_, code_;
};

} // namespace ligero::ntt
