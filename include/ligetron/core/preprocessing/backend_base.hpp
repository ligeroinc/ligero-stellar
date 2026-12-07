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

#include <ligetron/core/preprocessing/wires.hpp>
#include <ligetron/core/quadratic_relation.hpp>
#include <ligetron/core/wire.hpp>
#include <ligetron/core/wire_expr.hpp>
#include <ligetron/drbg/aes_ctr.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

namespace ligero::core::preprocessing {

template <ff::FiniteField Field,
          typename RandomnessToken = zero_monomial,
          typename RandomnessItem  = zero_monomial,
          bool EnableEncodePadding = true>
struct backend_base {
    using field_type            = Field;
    using value_type            = field_type;
    using randomness_token_type = RandomnessToken;
    using randomness_item_type  = RandomnessItem;

    struct randomness_recycler {
        void operator()(randomness_item_type *p) const { p->reset(); }
    };

    using randomness_pool_type =
        util::resource_pool<randomness_item_type, randomness_recycler>;
    using randomness_ptr = typename randomness_pool_type::ptr;

    using instance_type  = instance<field_type>;
    using witness_type   = witness<field_type, randomness_item_type, randomness_ptr>;

    struct witness_recycler {
        void operator()(witness_type *p) const { p->reset(); }
    };

    using witness_pool_type = util::resource_pool<witness_type, witness_recycler>;
    using witness_ptr = typename witness_pool_type::ptr;
    using quadratic_type = quadratic_relation<witness_type, witness_ptr>;
    using linear_witness_matrix_row = std::vector<witness_ptr>;
    using quadratic_witness_matrix_rows = std::vector<quadratic_type>;

    static constexpr size_t default_pool_size = 512;

    backend_base()
        requires(!EnableEncodePadding)
        : // : field_pool_(default_pool_size, field_recycler),
          witness_pool_(default_pool_size) {}

    template <typename RandomSeed>
        requires(EnableEncodePadding)
    backend_base(RandomSeed seed)
        : encoding_prng_(std::move(seed)),
          // field_pool_(default_pool_size, field_recycler),
          witness_pool_(default_pool_size) {}

    virtual ~backend_base() = default;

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

    // auto acquire_field() { return field_pool_.acquire_resource(); }

    witness_ptr acquire_witness() { return witness_pool_.acquire_resource(); }

    void uniform_encoding_padding(bool enabled) { uniform_padding_ = enabled; }

    witness_ptr generate_encoding_mask() {
        constexpr size_t num_u32_limbs =
            ff::field_traits<field_type>::num_u32_limbs;

        auto wit = acquire_witness();
        if constexpr (EnableEncodePadding) {
            auto rand_bytes = encoding_prng_.template next<uint32_t, num_u32_limbs>();
            if (uniform_padding_) {
                mpz_class raw;
                for (;;) {
                    mpz_import(raw.get_mpz_t(),rand_bytes.size(),-1,sizeof(uint32_t),0,0,rand_bytes.data());
                    if (raw < Field::modulus()) break;
                    rand_bytes=encoding_prng_.template next<uint32_t,num_u32_limbs>();
                }
            }
            wit->val() = rand_bytes;
        }
        return std::move(wit);
    }

    void pad_linear_witness_matrix_row(linear_witness_matrix_row& row) {
        // 1. Pad with zero if the input is less then the message size
        for (size_t i = row.size(); i < message_size(); i++) {
            auto wit = acquire_witness();
            row.push_back(std::move(wit));
        }

        // 2. Pad with random value using a DRBG
        for (size_t i = row.size(); i < padded_message_size(); i++) {
            row.push_back(generate_encoding_mask());
        }
    }

    void pad_quadratic_witness_matrix_rows(quadratic_witness_matrix_rows& rows) {
        // 1. Pad with zero if the input is less then the message size
        for (size_t i = rows.size(); i < message_size(); i++) {
            auto a = acquire_witness();
            auto b = acquire_witness();
            auto c = acquire_witness();

            rows.emplace_back(std::move(a), std::move(b), std::move(c));
        }

        // 2. Pad with random value using a DRBG
        for (size_t i = rows.size(); i < padded_message_size(); i++) {

            auto a = generate_encoding_mask();
            auto b = generate_encoding_mask();
            auto c = generate_encoding_mask();

            rows.emplace_back(std::move(a), std::move(b), std::move(c));
        }
    }

    void process_linear(linear_witness_matrix_row& row) {
        linear_count_ += row.size();
        pad_linear_witness_matrix_row(row);
        process_linear_witness_matrix_row(row);
    }

    void process_quadratic(quadratic_witness_matrix_rows& rows) {
        quadratic_count_ += rows.size();
        pad_quadratic_witness_matrix_rows(rows);
        process_quadratic_witness_matrix_rows(rows);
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
    virtual randomness_ptr scale_randomness(const randomness_token_type& r,
                                            const value_type& v) = 0;

    virtual void apply_randomness(const instance_type& ins,
                                  const randomness_token_type& r,
                                  util::sign sign) = 0;
    virtual void apply_randomness(witness_type& wit,
                                  const randomness_token_type& r,
                                  util::sign sign) = 0;

    virtual void process_linear_witness_matrix_row(linear_witness_matrix_row&) = 0;
    virtual void process_quadratic_witness_matrix_rows(quadratic_witness_matrix_rows&) = 0;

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
    bool uniform_padding_ = false;
    using randgen_type = std::conditional_t<EnableEncodePadding,
                                            drbg::aes_ctr_backend,
                                            zero_monomial>;
    [[no_unique_address]] randgen_type encoding_prng_;

    // util::resource_pool<field_type> field_pool_;
    witness_pool_type witness_pool_;

    // Stastistics
    size_t linear_count_ = 0, quadratic_count_ = 0;
};

} // namespace ligero::core::preprocessing
