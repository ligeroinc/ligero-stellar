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

#include <iostream>
#include <sstream>
#include <type_traits>

#include <ligetron/core/classic/instance.hpp>
#include <ligetron/core/classic/witness.hpp>
#include <ligetron/core/quadratic_relation.hpp>
#include <ligetron/core/wire.hpp>
#include <ligetron/core/wire_expr.hpp>
#include <ligetron/drbg/aes_ctr.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

namespace ligero::core::classic {

template <ff::FiniteField Field,
          typename Randomness      = nothing_t,
          bool EnableRandomPadding = true>
struct wire_policy_base {
    using field_type    = Field;
    using instance_type = instance<field_type>;
    using witness_type  = witness<field_type, Randomness>;

    using value_type      = field_type;
    using randomness_type = Randomness;

    struct field_recycler {
        void operator()(field_type *field) const { field->set_zero(); }
    };

    struct witness_recycler {
        void operator()(witness_type *witness) const { witness->reset(); }
    };

    using field_pool_type = util::resource_pool<field_type, field_recycler>;
    using witness_pool_type =
        util::resource_pool<witness_type, witness_recycler>;
    using field_ptr = typename field_pool_type::ptr;
    using witness_ptr = typename witness_pool_type::ptr;
    using randomness_ptr =
        std::conditional_t<std::same_as<randomness_type, field_type>,
                           field_ptr,
                           util::resource_ptr<randomness_type>>;
    using quadratic_type = quadratic_relation<witness_type, witness_ptr>;

    static constexpr size_t default_pool_size = 512;

    wire_policy_base()
        requires(!EnableRandomPadding)
        : field_pool_(default_pool_size),
          witness_pool_(default_pool_size) {}

    template <typename RandomSeed>
        requires(EnableRandomPadding)
    wire_policy_base(RandomSeed seed)
        : encoding_prng_(std::move(seed)),
          field_pool_(default_pool_size),
          witness_pool_(default_pool_size) {}

    virtual ~wire_policy_base() = default;

    void export_limbs(std::span<const witness_ptr> view,
                      std::vector<uint64_t>& out) {
        std::fill(out.begin(), out.end(), 0u);
        for (size_t i = 0, pos = 0; i < view.size(); i++) {
            view[i]->val().export_limbs(out.begin() + pos, out.end());
            pos += ff::field_traits<field_type>::num_u64_limbs;
        }
    }

    void export_limbs(std::span<const quadratic_type> view,
                      size_t row,
                      std::vector<uint64_t>& out) {
        size_t pos = 0;
        std::fill(out.begin(), out.end(), 0u);
        for (const auto& quad : view) {
            quad[row]->val().export_limbs(out.begin() + pos, out.end());
            pos += ff::field_traits<field_type>::num_u64_limbs;
        }
    }

    auto acquire_field() { return field_pool_.acquire_resource(); }

    witness_ptr acquire_witness() { return witness_pool_.acquire_resource(); }

    witness_ptr generate_encoding_mask() {
        constexpr size_t num_u32_limbs =
            ff::field_traits<field_type>::num_u32_limbs;

        auto wit = acquire_witness();
        if constexpr (EnableRandomPadding) {
            auto rand_bytes =
                encoding_prng_.template next<uint32_t, num_u32_limbs>();
            wit->val() = rand_bytes;
        }
        return std::move(wit);
    }

    void pad_linear_message(std::vector<witness_ptr>& vec) {
        // 1. Pad with zero if the input is less then the message size
        for (size_t i = vec.size(); i < message_size(); i++) {
            auto wit = acquire_witness();
            vec.push_back(std::move(wit));
        }

        // 2. Pad with random value using a DRBG
        for (size_t i = vec.size(); i < padded_message_size(); i++) {
            vec.push_back(generate_encoding_mask());
        }
    }

    void pad_quadratic_message(std::vector<quadratic_type>& vec) {
        // 1. Pad with zero if the input is less then the message size
        for (size_t i = vec.size(); i < message_size(); i++) {
            auto a = acquire_witness();
            auto b = acquire_witness();
            auto c = acquire_witness();

            vec.emplace_back(std::move(a), std::move(b), std::move(c));
        }

        // 2. Pad with random value using a DRBG
        for (size_t i = vec.size(); i < padded_message_size(); i++) {

            auto a = generate_encoding_mask();
            auto b = generate_encoding_mask();
            auto c = generate_encoding_mask();

            vec.emplace_back(std::move(a), std::move(b), std::move(c));
        }
    }

    void process_linear(std::vector<witness_ptr>& vec) {
        linear_count_ += vec.size();
        pad_linear_message(vec);
        process_linear_view(vec);
    }

    void process_quadratic(std::vector<quadratic_type>& vec) {
        quadratic_count_ += vec.size();
        pad_quadratic_message(vec);
        process_quadratic_view(vec);
    }

    void update_codeword_mask() {
        std::vector<witness_ptr> mask;

        // Generate a mask for code test such that [0, l) are all randoms
        // [l, k) are all 0s
        size_t i;
        for (i = 0; i < message_size(); i++) {
            mask.emplace_back(generate_encoding_mask());
        }

        for (i = message_size(); i < padded_message_size(); i++) {
            mask.emplace_back(acquire_witness());
        }

        process_code_mask(mask);
    }

    void update_linear_mask() {
        /// Generate a mask for linear test such that [0, l) add up to 0
        /// and [l, 2k) are randoms
        /// Fill the first 2l position with [0, r, 0, r...] pattern
        /// such that when decode with 2k-point NTT the first l
        /// positions will be all zeros
        std::vector<witness_ptr> mask;

        field_type sum;
        for (size_t i = 0; i < message_size() - 1; i++) {
            mask.emplace_back(acquire_witness());
            auto r = generate_encoding_mask();
            field_type::add(sum, sum, r->val());
            mask.emplace_back(std::move(r));
        }

        auto w   = acquire_witness();
        w->val() = -sum;

        mask.emplace_back(acquire_witness());
        mask.emplace_back(std::move(w));

        assert(mask.size() == 2 * message_size());

        while (mask.size() < 2 * padded_message_size()) {
            mask.emplace_back(generate_encoding_mask());
        }

        process_linear_mask(mask);
    }

    void update_quadratic_mask() {
        /// Generate a mask for quadratic test such that [0, l) are 0
        /// and [l, 2k) are randoms
        /// Fill the first 2l position with [0, random, 0, random...]
        /// such that when decode with 2k-point NTT the first l position are 0s
        std::vector<witness_ptr> mask;

        for (size_t i = 0; i < message_size(); i++) {
            mask.emplace_back(acquire_witness());
            mask.emplace_back(generate_encoding_mask());
        }

        while (mask.size() < 2 * padded_message_size()) {
            mask.emplace_back(generate_encoding_mask());
        }

        process_quadratic_mask(mask);
    }

    virtual size_t message_size() const noexcept        = 0;
    virtual size_t padded_message_size() const noexcept = 0;
    virtual size_t codeword_size() const noexcept       = 0;

    [[nodiscard]]
    virtual randomness_ptr derive_linear_randomness() = 0;

    [[nodiscard]]
    virtual randomness_ptr scale_randomness(const randomness_type& r,
                                            const value_type& v) = 0;

    virtual void apply_randomness(const instance_type& ins,
                                  const randomness_type& r,
                                  util::sign sign) = 0;
    virtual void apply_randomness(witness_type& wit,
                                  const randomness_type& r,
                                  util::sign sign) = 0;

    virtual void process_linear_view(std::span<const witness_ptr>)       = 0;
    virtual void process_quadratic_view(std::span<const quadratic_type>) = 0;

    virtual void process_code_mask(std::span<const witness_ptr>)      = 0;
    virtual void process_linear_mask(std::span<const witness_ptr>)    = 0;
    virtual void process_quadratic_mask(std::span<const witness_ptr>) = 0;

    virtual void shutdown() = 0;

    void finalize() {
        update_codeword_mask();
        update_linear_mask();
        update_quadratic_mask();

        shutdown();
    }

protected:
    using randgen_type = std::
        conditional_t<EnableRandomPadding, drbg::aes_ctr_backend, nothing_t>;
    [[no_unique_address]] randgen_type encoding_prng_;

    field_pool_type field_pool_;
    witness_pool_type witness_pool_;

    // Stastistics
    size_t linear_count_ = 0, quadratic_count_ = 0;
};

} // namespace ligero::core::classic
