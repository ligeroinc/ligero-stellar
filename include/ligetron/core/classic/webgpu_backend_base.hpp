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
#include <ligetron/ff/concepts.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

#include <ligetron/drbg/aes_ctr.hpp>

#include <wgpu.hpp>

namespace ligero {
namespace core {
namespace classic {

template <ff::FiniteField Field, bool enable_randomness = false>
struct webgpu_backend_base {
    using field_type    = Field;
    using instance_type = instance<field_type>;
    using witness_type  = witness<field_type, false>;

    using value_type = field_type;
    using randomness_type =
        std::conditional_t<enable_randomness, field_type, nothing_t>;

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
        std::conditional_t<enable_randomness,
                           field_ptr,
                           util::resource_ptr<randomness_type>>;
    using quadratic_type = quadratic_relation<witness_type, witness_ptr>;

    static constexpr size_t default_pool_size = 128;

    webgpu_backend_base(webgpu_context& exe,
                        drbg::aes_ctr_backend encoding_prng,
                        size_t message_size,
                        size_t padded_message_size,
                        size_t codeword_size)
        : executor_(exe), encoding_prng_(std::move(encoding_prng)),
          message_size_(message_size),
          padded_message_size_(padded_message_size),
          codeword_size_(codeword_size),
          field_pool_(default_pool_size),
          wit_pool_(default_pool_size) {}

    virtual ~webgpu_backend_base() = default;

    size_t message_size() const noexcept { return message_size_; }
    size_t padded_message_size() const noexcept { return padded_message_size_; }
    size_t codeword_size() const noexcept { return codeword_size_; }

    size_t linear_batch_size() const noexcept { return message_size_; }
    size_t quadratic_batch_size() const noexcept { return message_size_; }

    auto& executor() { return executor_; }
    const auto& executor() const { return executor_; }

    witness_ptr acquire_witness() { return wit_pool_.acquire_resource(); }

    void pad_linear_message(std::vector<witness_ptr>& vec) {
        // 1. Pad with zero if the input is less then the message size
        for (size_t i = vec.size(); i < message_size(); i++) {
            auto wit = acquire_witness();
            vec.push_back(std::move(wit));
        }

        // 2. Pad with random value using a DRBG
        constexpr size_t num_u32_limbs =
            field_type::num_bytes / sizeof(uint32_t);
        for (size_t i = vec.size(); i < padded_message_size(); i++) {
            auto rand_bytes =
                encoding_prng_.template next<uint32_t, num_u32_limbs>();
            auto wit   = acquire_witness();
            wit->val() = rand_bytes;
            vec.push_back(std::move(wit));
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
        constexpr size_t num_u32_limbs =
            field_type::num_bytes / sizeof(uint32_t);
        for (size_t i = vec.size(); i < padded_message_size(); i++) {

            auto a = acquire_witness();
            auto b = acquire_witness();
            auto c = acquire_witness();
            {
                auto rand_bytes =
                    encoding_prng_.template next<uint32_t, num_u32_limbs>();
                a->val() = rand_bytes;
            }

            {
                auto rand_bytes =
                    encoding_prng_.template next<uint32_t, num_u32_limbs>();
                b->val() = rand_bytes;
            }

            {
                auto rand_bytes =
                    encoding_prng_.template next<uint32_t, num_u32_limbs>();
                c->val() = rand_bytes;
            }

            vec.emplace_back(std::move(a), std::move(b), std::move(c));
        }
    }

    void process_linear(std::vector<witness_ptr>& vec) {
        pad_linear_message(vec);
        process_linear_view(vec);
    }

    void process_quadratic(std::vector<quadratic_type>& vec) {
        pad_quadratic_message(vec);
        process_quadratic_view(vec);
    }

    virtual randomness_ptr derive_linear_randomness() = 0;
    virtual randomness_ptr scale_randomness(const randomness_type& r,
                                            const value_type& v) = 0;
    virtual void apply_randomness(const instance_type& ins,
                                  const randomness_type& r,
                                  util::sign sign)                  = 0;
    virtual void apply_randomness(const witness_type& wit,
                                  const randomness_type& r,
                                  util::sign sign)                  = 0;

    virtual void process_linear_view(std::span<const witness_ptr>)       = 0;
    virtual void process_quadratic_view(std::span<const quadratic_type>) = 0;

    virtual void finalize() = 0;

protected:
    webgpu_context& executor_;
    drbg::aes_ctr_backend encoding_prng_;
    size_t message_size_;
    size_t padded_message_size_;
    size_t codeword_size_;

    field_pool_type field_pool_;
    witness_pool_type wit_pool_;
};

// template <ff::FiniteField Field, typename DRBG>
// struct wire_backend_base {
//     using field_type = Field;
//     using value_type = field_type;
//     using randomness_type = field_type;
//     using drbg_type = DRBG;

//     static constexpr size_t default_pool_size = 2048;

//     virtual ~wire_backend_base() = default;

//     wire_backend_base()
//         : field_pool_(default_pool_size, [](field_type *f) {
//         f->set_zero();
//         }) {
//     }

//     util::resource_ptr<randomness_type> derive_randomness() {
//         auto r = field_pool_.acquire_resource();
//         auto random_bytes = drbg_(field_type::num_bytes);
//         r->import_limbs(random_bytes);
//         return r;
//     }

//     util::resource_ptr<randomness_type>
//     scale_randomness(const randomness_type& r, const value_type& v) {
//         auto sr = field_pool_.acquire_resource();
//         field_type::mul(*sr, r, v);
//         return sr;
//     }

//     void apply_randomness(const instance& ins,
//                           const randomness_type& r,
//                           util::sign sign) {
//         auto tmp = field_pool_.acquire_resource();
//         field_type::mul(*tmp, ins.val(), r);

//         if (sign.is_positive()) {
//             field_type::add(ksum_, ksum_, *tmp);
//         } else {
//             field_type::sub(ksum_, ksum_, *tmp);
//         }
//     }

//     void apply_randomness(witness& wit,
//                           const randomness_type& r,
//                           util::sign sign) const {
//         if (sign.is_positive()) {
//             field_type::add(wit.rand(), wit.rand(), r);
//         } else {
//             field_type::sub(wit.rand(), wit.rand(), r);
//         }
//     }

//     auto& const_sum() { return ksum_; }
//     const auto& const_sum() const { return ksum_; }

// private:
//     drbg_type drbg_;
//     util::resource_pool<field_type> field_pool_;
//     randomness_type ksum_;
// };

} // namespace classic
} // namespace core
} // namespace ligero
