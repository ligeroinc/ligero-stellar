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
#include <ligetron/ntt/root_of_unity.hpp>

#include <ranges>
#include <stdexcept>

namespace ligero::ntt {

namespace detail {
/**
 * @brief Reverses the order of all bits in a 32-bit unsigned integer.
 *
 * Bit `i` in the input becomes bit `31 - i` in the result.
 *
 * This uses a divide-and-conquer sequence of mask-and-shift operations:
 * adjacent bits are swapped first, followed by 2-bit groups, 4-bit groups,
 * bytes, and finally the two 16-bit halves.
 *
 * @param value The 32-bit value whose bits are to be reversed.
 * @return The value with all 32 bits in reverse order.
 *
 * @note This function performs no allocation and has constant execution cost.
 *
 * @code
 * reverse_bits(0x00000001u) == 0x80000000u
 * reverse_bits(0x0000000Fu) == 0xF0000000u
 * @endcode
 */
constexpr uint32_t reverse_bits(uint32_t x) noexcept {
    x = ((x & 0x55555555u) << 1) | ((x >> 1) & 0x55555555u);
    x = ((x & 0x33333333u) << 2) | ((x >> 2) & 0x33333333u);
    x = ((x & 0x0F0F0F0Fu) << 4) | ((x >> 4) & 0x0F0F0F0Fu);
    x = ((x & 0x00FF00FFu) << 8) | ((x >> 8) & 0x00FF00FFu);
    return (x << 16) | (x >> 16);
}

template <ff::FiniteField Field>
struct radix2_context_impl {
    using field_type = Field;

    radix2_context_impl(const root_of_unity<field_type>& root, uint32_t log2_degree)
        : log2_degree_(log2_degree) {

        if (log2_degree == 0 || log2_degree > root.order_log2()) {
            throw std::invalid_argument(std::format("Invalid NTT degree {}", log2_degree));
        }

        omega_base_ = root.pow_2exp(root.order_log2() - log2_degree);
        for (uint32_t exp : std::views::indices(1u << (log2_degree_ - 1))) {
            field_type pow;
            field_type::powm_ui(pow, omega_base_, exp);
            omegas_.push_back(std::move(pow));
        }
    }

    void run(std::span<field_type> bit_reversed_inout) const {
        if (bit_reversed_inout.size() != size_t{1} << log2_degree_) {
            throw std::invalid_argument(std::format("Invalid input size {}, expect {}",
                                                    bit_reversed_inout.size(),
                                                    size_t{1} << log2_degree_));
        }

        for (uint32_t iter : std::views::indices(log2_degree_)) {
            const uint32_t half_block_size = 1u << iter;
            const uint32_t block_size = half_block_size << 1;
            const uint32_t omega_stride = 1u << (log2_degree_ - (iter + 1));
            // #pragma omp parallel for
            for (size_t base = 0; base < bit_reversed_inout.size(); base += block_size) {
                for (size_t i : std::views::indices(half_block_size)) {
                    const size_t input_idx = base + i;
                    const size_t omega_idx = i * omega_stride;

                    const field_type x = bit_reversed_inout[input_idx];
                    const field_type y = bit_reversed_inout[input_idx + half_block_size];
                    const field_type& w = omegas_[omega_idx];

                    const field_type wy = w * y;
                    bit_reversed_inout[input_idx] = x + wy;
                    bit_reversed_inout[input_idx + half_block_size] = x - wy;
                }
            }
        }
    }

private:
    uint32_t log2_degree_;
    field_type omega_base_;
    std::vector<field_type> omegas_;
};

} // namespace detail

template <ff::FiniteField Field>
struct radix2_context {
    using field_type = Field;

    radix2_context(const root_of_unity<field_type>& root, uint32_t log2_degree)
        : log2_degree_(log2_degree), forward_(root, log2_degree),
          inverse_(root.inverse(), log2_degree) {}

    void bit_reverse_permute(std::span<field_type> inout) const {
        for (uint32_t idx : std::views::iota(1u, static_cast<uint32_t>(inout.size()))) {
            uint32_t rev_idx = detail::reverse_bits(idx) >> (32u - log2_degree_);
            if (idx < rev_idx) {
                std::swap(inout[idx], inout[rev_idx]);
            }
        }
    }

    void forward(std::span<field_type> inout) const {
        bit_reverse_permute(inout);
        forward_.run(inout);
    }

    void inverse(std::span<field_type> inout) const {
        bit_reverse_permute(inout);
        inverse_.run(inout);

        field_type inv_degree{1u << log2_degree_};
        field_type::inv(inv_degree, inv_degree);
        for (auto& v : inout) {
            v *= inv_degree; 
        }
    }
    
private:
    uint32_t log2_degree_;
    detail::radix2_context_impl<field_type> forward_, inverse_;
};

} // namespace ligero::ntt
