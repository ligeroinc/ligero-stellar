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
#include <ligetron/core/classic/types.hpp>
#include <ligetron/core/classic/wire_policy_base.hpp>
#include <ligetron/core/classic/witness.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

#include <wgpu.hpp>
#include <zkp/hash.hpp>

namespace ligero::core::classic {

template <ff::FiniteField Field, typename Hasher = vm::zkp::sha256>
struct stage1_webgpu_backend : public wire_policy_base<Field> {
    using field_type  = Field;
    using base_type   = wire_policy_base<field_type>;
    using digest_type = typename Hasher::digest;

    using typename base_type::instance_type;
    using typename base_type::quadratic_type;
    using typename base_type::randomness_type;
    using typename base_type::value_type;
    using typename base_type::witness_ptr;
    using typename base_type::witness_type;

    template <typename EncodingRandomSeed>
    stage1_webgpu_backend(webgpu_context& exe,
                          EncodingRandomSeed seed,
                          stage1_data_sink<digest_type>& sink)
        : base_type(seed), exe_(exe), stage1_sink_(sink) {

        exe_.sha256_init(codeword_size());

        // batch_randomness_.resize(params::sample_size);
        limbs_.resize(exe_.encoding_size() *
                      ff::field_traits<field_type>::num_u64_limbs);

        for (size_t i = 0; i < 3; i++) {
            device_bufs_[i] = exe_.make_codeword_buffer();
        }

        size_t num_element = codeword_size();
        size_t buffer_size = num_element * sizeof(typename Hasher::digest);

        sha256_ctx_buf_ = exe_.make_device_buffer(
            exe_.encoding_size() *
            sizeof(typename webgpu_context::sha256_context));
        sha256_digest_buf_ = exe_.make_device_buffer(buffer_size);

        sha256_ctx_binding_ =
            exe_.bind_sha256_context(sha256_ctx_buf_, sha256_digest_buf_);

        for (size_t i = 0; i < 3; i++) {
            ntt_bindings_[i]    = exe_.bind_ntt(device_bufs_[i]);
            sha256_bindings_[i] = exe_.bind_sha256_buffer(device_bufs_[i]);
        }

        // Initialize SHA256 context
        // --------------------------------------------------
        exe_.sha256_digest_init(sha256_ctx_binding_);
    }

    size_t message_size() const noexcept override {
        return exe_.message_size();
    }

    size_t padded_message_size() const noexcept override {
        return exe_.padding_size();
    }

    size_t codeword_size() const noexcept override {
        return exe_.encoding_size();
    }

    typename base_type::randomness_ptr
    derive_linear_randomness() final override {
        return nullptr;
    }

    typename base_type::randomness_ptr
    scale_randomness(const randomness_type& r,
                     const value_type& v) final override {
        return nullptr;
    }

    void apply_randomness(const instance_type& ins,
                          const randomness_type& r,
                          util::sign sign) final override {
        // Do nothing with randomness in stage1
    }

    void apply_randomness(witness_type& wit,
                          const randomness_type& r,
                          util::sign sign) final override {
        // Do nothing with randomness in stage 1
    }

    void process_linear_view(std::span<const witness_ptr> view) final override {
        this->export_limbs(view, limbs_);

        exe_.write_buffer_clear(device_bufs_[0], limbs_.data(), limbs_.size());
        exe_.encode_ntt_device(ntt_bindings_[0]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[0]);
    }

    void process_quadratic_view(
        std::span<const quadratic_type> view) final override {
        for (size_t iter = 0; iter < 3; iter++) {
            this->export_limbs(view, iter, limbs_);

            exe_.write_buffer_clear(
                device_bufs_[iter], limbs_.data(), limbs_.size());
            exe_.encode_ntt_device(ntt_bindings_[iter]);
            exe_.sha256_digest_update(sha256_ctx_binding_,
                                      sha256_bindings_[iter]);
        }
    }

    void process_code_mask(std::span<const witness_ptr> mask) override {
        process_linear_view(mask);
    }

    void process_linear_mask(std::span<const witness_ptr> mask) override {
        this->export_limbs(mask, limbs_);

        exe_.write_buffer_clear(device_bufs_[1], limbs_.data(), limbs_.size());
        exe_.ntt_inverse_2k(ntt_bindings_[1]);
        exe_.ntt_forward_n(ntt_bindings_[1]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[1]);
    }

    void process_quadratic_mask(std::span<const witness_ptr> mask) override {
        this->export_limbs(mask, limbs_);

        exe_.write_buffer_clear(device_bufs_[2], limbs_.data(), limbs_.size());
        exe_.ntt_inverse_2k(ntt_bindings_[2]);
        exe_.ntt_forward_n(ntt_bindings_[2]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[2]);
    }

    void shutdown() final override {
        std::cout << "Num linear constraints: " << this->linear_count_
                  << std::endl;
        std::cout << "Num quadratic constraints: " << this->quadratic_count_
                  << std::endl;

        exe_.sha256_digest_final(sha256_ctx_binding_);
        stage1_sink_.digests =
            exe_.template copy_to_host<digest_type>(sha256_digest_buf_);
    }

private:
    webgpu_context& exe_;
    stage1_data_sink<digest_type>& stage1_sink_;

    // mpz_vector batch_randomness_;
    std::vector<uint64_t> limbs_;

    size_t num_equal_gates_ = 0, num_mul_gates_ = 0;

    std::array<webgpu::buffer_view, 3> device_bufs_;
    webgpu::buffer_view sha256_ctx_buf_, sha256_digest_buf_;

    webgpu::buffer_binding sha256_ctx_binding_;
    std::array<webgpu::buffer_binding, 3> ntt_bindings_;
    std::array<webgpu::buffer_binding, 3> sha256_bindings_;
};

} // namespace ligero::core::classic
