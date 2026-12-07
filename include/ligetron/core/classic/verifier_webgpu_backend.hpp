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

#include <boost/serialization/vector.hpp>

#include <ligetron/core/classic/instance.hpp>
#include <ligetron/core/classic/types.hpp>
#include <ligetron/core/classic/wire_policy_base.hpp>
#include <ligetron/core/classic/witness.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>

#include <params.hpp>
#include <util/portable_sample.hpp>
#include <wgpu.hpp>
#include <zkp/hash.hpp>
#include <zkp/random.hpp>

namespace ligero::core::classic {

template <ff::FiniteField Field,
          typename Hasher,
          typename RandomGen,
          typename InputArchive>
struct verifier_webgpu_backend : public wire_policy_base<Field, Field, false> {
    using field_type  = Field;
    using base_type   = wire_policy_base<field_type, field_type, false>;
    using digest_type = typename Hasher::digest;

    using typename base_type::instance_type;
    using typename base_type::quadratic_type;
    using typename base_type::randomness_type;
    using typename base_type::value_type;
    using typename base_type::witness_ptr;
    using typename base_type::witness_type;

    static constexpr size_t num_u32_limbs =
        ff::field_traits<field_type>::num_u32_limbs;

    template <typename RandomSeed, typename SampleSeed>
    verifier_webgpu_backend(webgpu_context& exe,
                            InputArchive& ia,
                            RandomSeed rand_seed,
                            SampleSeed sample_seed,
                            verifier_data_sink& sink)
        : exe_(exe), ia_(ia), code_randgen_(rand_seed),
          linear_randgen_(rand_seed), quad_randgen_(rand_seed), sink_(sink) {

        const size_t sampling_size = vm::params::sample_size;

        // Note: this function will set `sampling_indexes_` from given seed
        regenerate_sampling_index(sample_seed);
        assert(sampling_indexes_.size() == sampling_size);

        ia_ >> prover_code_limbs_;
        ia_ >> prover_linear_limbs_;
        ia_ >> prover_quad_limbs_;
        ia_ >> host_samplings_;

        // for (size_t i = 0; i < host_samplings_.size(); i += 8) {
        //     std::cout << i / 8 << ": " << std::endl;
        //     for (size_t j = 0; j < 8; j++) {
        //         std::cout << host_samplings_[i + j] << " ";
        //     }
        //     std::cout << std::endl;
        // }

        exe_.sha256_init(sampling_size);
        exe_.sampling_init(sampling_indexes_);

        const size_t limb_size =
            exe_.padding_size() * ff::field_traits<field_type>::num_u64_limbs;
        limbs_.resize(limb_size);

        sha256_ctx_buf_ = exe_.make_device_buffer(
            sampling_size * sizeof(typename webgpu_context::sha256_context));
        sha256_digest_buf_ =
            exe.make_device_buffer(sampling_size * sizeof(digest_type));

        code_buf_   = exe.make_sample_buffer();
        linear_buf_ = exe.make_sample_buffer();
        quad_buf_   = exe.make_sample_buffer();
        tmp1_buf_   = exe.make_sample_buffer();
        tmp2_buf_   = exe.make_sample_buffer();

        for (size_t i = 0; i < 3; i++) {
            val_bufs_[i]    = exe_.make_sample_buffer();
            sample_bufs_[i] = exe_.make_sample_buffer();
            rand_bufs_[i]   = exe_.make_codeword_buffer();
        }

        sha256_ctx_binding_ =
            exe_.bind_sha256_context(sha256_ctx_buf_, sha256_digest_buf_);
        exe_.sha256_digest_init(sha256_ctx_binding_);

        // --------------------------------------------------

        for (size_t i = 0; i < 3; i++) {
            sha256_bindings_[i] = exe_.bind_sha256_buffer(val_bufs_[i]);

            ntt_rand_bindings_[i] = exe_.bind_ntt(rand_bufs_[i]);

            code_bindings_[i] = exe_.bind_eltwise2(val_bufs_[i], code_buf_);
            linear_bindings_[i] =
                exe_.bind_eltwise3(val_bufs_[i], sample_bufs_[i], linear_buf_);

            sampling_bindings_[i] =
                exe_.bind_sampling(rand_bufs_[i], sample_bufs_[i]);
        }

        // Quadratic check
        // Step 1: compute A * B
        quad_bindings_[0] =
            exe_.bind_eltwise3(val_bufs_[0], val_bufs_[1], tmp1_buf_);
        // Step 2: compute A * B - C
        quad_bindings_[1] =
            exe_.bind_eltwise3(tmp1_buf_, val_bufs_[2], tmp2_buf_);
        // Step 3: aggregate
        quad_bindings_[2] = exe_.bind_eltwise2(tmp2_buf_, quad_buf_);

        mask_bindings_[1] = exe_.bind_eltwise2(val_bufs_[1], linear_buf_);
        mask_bindings_[2] = exe_.bind_eltwise2(val_bufs_[2], quad_buf_);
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
        auto r = this->field_pool_.acquire_resource();
        auto bytes =
            linear_randgen_
                .template next<uint64_t,
                               ff::field_traits<field_type>::num_u64_limbs>();
        r->import_limbs(bytes);
        return r;
    }

    typename base_type::randomness_ptr
    scale_randomness(const randomness_type& r,
                     const value_type& v) final override {
        auto sr = this->field_pool_.acquire_resource();
        field_type::mul(*sr, r, v);
        return sr;
    }

    void apply_randomness(const instance_type& ins,
                          const randomness_type& r,
                          util::sign sign) final override {
        auto tmp = this->field_pool_.acquire_resource();
        field_type::mul(*tmp, ins.val(), r);

        if (sign.is_positive()) {
            field_type::add(ksum_, ksum_, *tmp);
        } else {
            field_type::sub(ksum_, ksum_, *tmp);
        }
    }

    void apply_randomness(witness_type& wit,
                          const randomness_type& r,
                          util::sign sign) final override {
        if (sign.is_positive()) {
            field_type::add(wit.rand(), wit.rand(), r);
        } else {
            field_type::sub(wit.rand(), wit.rand(), r);
        }
    }

    void process_linear_view(std::span<const witness_ptr> view) final override {
        const size_t num_limbs = ff::field_traits<field_type>::num_u64_limbs;

        pop_sample(val_bufs_[0]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[0]);

        std::fill(limbs_.begin(), limbs_.end(), 0u);
        for (size_t i = 0, pos = 0; i < view.size(); i++) {
            view[i]->rand().export_limbs(limbs_.begin() + pos, num_limbs);
            pos += num_limbs;
        }

        exe_.write_buffer_clear(rand_bufs_[0], limbs_.data(), limbs_.size());
        exe_.encode_ntt_device(ntt_rand_bindings_[0]);
        sample_row(sampling_bindings_[0]);

        check_codeword(code_bindings_[0]);
        check_linear_relation(linear_bindings_[0]);
    }

    void process_quadratic_view(
        std::span<const quadratic_type> view) final override {
        const size_t num_limbs = ff::field_traits<field_type>::num_u64_limbs;

        for (size_t iter = 0; iter < 3; iter++) {
            size_t pos = 0;
            std::fill(limbs_.begin(), limbs_.end(), 0u);

            pop_sample(val_bufs_[iter]);
            exe_.sha256_digest_update(sha256_ctx_binding_,
                                      sha256_bindings_[iter]);

            for (const auto& q : view) {
                q[iter]->rand().export_limbs(limbs_.begin() + pos, num_limbs);
                pos += num_limbs;
            }

            exe_.write_buffer_clear(
                rand_bufs_[iter], limbs_.data(), limbs_.size());
            exe_.encode_ntt_device(ntt_rand_bindings_[iter]);

            sample_row(sampling_bindings_[iter]);

            check_codeword(code_bindings_[iter]);
            check_linear_relation(linear_bindings_[iter]);
        }

        check_quadratic_relation();
    }

    void process_code_mask(std::span<const witness_ptr> mask) override {
        pop_sample(val_bufs_[0]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[0]);
        exe_.EltwiseAddAssignMod(code_bindings_[0]);
    }

    void process_linear_mask(std::span<const witness_ptr>) override {
        pop_sample(val_bufs_[1]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[1]);
        exe_.EltwiseAddAssignMod(mask_bindings_[1]);
    }

    void process_quadratic_mask(std::span<const witness_ptr>) override {
        pop_sample(val_bufs_[2]);
        exe_.sha256_digest_update(sha256_ctx_binding_, sha256_bindings_[2]);
        exe_.EltwiseAddAssignMod(mask_bindings_[2]);
    }

    void shutdown() override {
        std::cout << "Num linear constraints: " << this->linear_count_
                  << std::endl;
        std::cout << "Num quadratic constraints: " << this->quadratic_count_
                  << std::endl;

        auto is_code_valid   = validate_code();
        auto is_linear_valid = validate_linear();
        auto is_quad_valid   = validate_quadratic();

        std::cout << std::format("Validating code check:      {}",
                                 is_code_valid)
                  << std::endl;
        std::cout << std::format("Validating linear check:    {}",
                                 is_linear_valid)
                  << std::endl;
        std::cout << std::format("Validating quadratic check: {}",
                                 is_quad_valid)
                  << std::endl;
    }

private:
    template <typename Seed>
    void regenerate_sampling_index(Seed seed) {
        vm::zkp::hash_random_engine<vm::zkp::sha256> engine(
            std::bit_cast<typename vm::zkp::sha256::digest>(seed));
        std::vector<uint32_t> lottery_pool(exe_.encoding_size());

        std::iota(lottery_pool.begin(), lottery_pool.end(), 0);
        vm::portable_sample(lottery_pool.begin(),
                            lottery_pool.end(),
                            std::back_inserter(sampling_indexes_),
                            vm::params::sample_size,
                            engine);
        std::sort(sampling_indexes_.begin(), sampling_indexes_.end());

        assert(sampling_indexes_.size() == vm::params::sample_size);
    }

    void pop_sample(webgpu::buffer_view buf) {
        const size_t limbs_count = sampling_indexes_.size() * num_u32_limbs;
        exe_.write_buffer(
            buf, host_samplings_.data() + input_offset_, limbs_count);

        input_offset_ += limbs_count;
    }

    void sample_row(webgpu::buffer_binding bind) {
        exe_.sample_gather(bind, 0);
    }

    void check_codeword(webgpu::buffer_binding bind) {
        auto r = this->acquire_field();
        r->import_limbs(
            code_randgen_
                .template next<uint64_t,
                               ff::field_traits<field_type>::num_u64_limbs>());

        exe_.EltwiseFMAMod(bind, r->data());
    }

    void check_linear_relation(webgpu::buffer_binding bind) {
        exe_.EltwiseFMAMod(bind);
    }

    void check_quadratic_relation() {
        auto r = this->acquire_field();
        r->import_limbs(
            quad_randgen_
                .template next<uint64_t,
                               ff::field_traits<field_type>::num_u64_limbs>());

        exe_.EltwiseMultMod(quad_bindings_[0]);
        exe_.EltwiseSubMod(quad_bindings_[1]);
        exe_.EltwiseFMAMod(quad_bindings_[2], r->data());
    }

    bool validate_code() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.write_buffer(
            buf, prover_code_limbs_.data(), prover_code_limbs_.size());

        exe_.decode_ntt_device(bind);
        auto decoded_code_limbs = exe_.template copy_to_host<uint32_t>(buf);

        const size_t offset = exe_.padding_size() * num_u32_limbs;
        sink_.is_prover_codeword_valid =
            std::all_of(decoded_code_limbs.cbegin() + offset,
                        decoded_code_limbs.cend(),
                        [](const uint32_t v) { return v == 0; });

        // --------------------------------------------------

        auto sample_limbs = exe_.template copy_to_host<uint32_t>(code_buf_);

        sink_.is_verifier_codeword_equal = true;
        for (size_t i = 0; i < sampling_indexes_.size(); i++) {
            const size_t index = sampling_indexes_[i];
            auto begin = prover_code_limbs_.begin() + index * num_u32_limbs;
            sink_.is_verifier_codeword_equal &=
                std::equal(begin,
                           begin + num_u32_limbs,
                           sample_limbs.begin() + i * num_u32_limbs);
        }

        return sink_.is_prover_codeword_valid &&
               sink_.is_verifier_codeword_equal;
    }

    bool validate_linear() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.write_buffer(
            buf, prover_linear_limbs_.data(), prover_linear_limbs_.size());
        exe_.decode_ntt_device(bind);

        auto decoded_limbs = exe_.template copy_to_host<uint32_t>(buf);

        field_type tmp;
        field_type acc = ksum_;

        // std::cout << "ksum: " << ksum_ << std::endl;

        for (size_t i = 0; i < exe_.message_size(); i++) {
            auto begin = decoded_limbs.begin() + i * num_u32_limbs;
            tmp.import_limbs(begin, begin + num_u32_limbs);

            field_type::add(acc, acc, tmp);
        }

        // std::cout << "acc: " << acc << std::endl;
        sink_.is_prover_linear_valid = acc == field_type{0u};

        // --------------------------------------------------

        auto sample_limbs = exe_.template copy_to_host<uint32_t>(linear_buf_);

        sink_.is_verifier_linear_equal = true;
        for (size_t i = 0; i < sampling_indexes_.size(); i++) {
            const size_t index = sampling_indexes_[i];
            auto begin = prover_linear_limbs_.begin() + index * num_u32_limbs;
            sink_.is_verifier_linear_equal &=
                std::equal(begin,
                           begin + num_u32_limbs,
                           sample_limbs.begin() + i * num_u32_limbs);
        }

        return sink_.is_prover_linear_valid && sink_.is_verifier_linear_equal;
    }

    bool validate_quadratic() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.write_buffer(
            buf, prover_quad_limbs_.data(), prover_quad_limbs_.size());
        exe_.decode_ntt_device(bind);
        auto decoded_limbs = exe_.template copy_to_host<uint32_t>(buf);

        sink_.is_prover_quadratic_valid = std::all_of(
            decoded_limbs.begin(),
            decoded_limbs.begin() + exe_.message_size() * num_u32_limbs,
            [](uint32_t v) { return v == 0; });

        //--------------------------------------------------

        auto sample_limbs = exe_.template copy_to_host<uint32_t>(quad_buf_);

        sink_.is_verifier_quadratic_equal = true;
        for (size_t i = 0; i < sampling_indexes_.size(); i++) {
            const size_t index = sampling_indexes_[i];
            auto begin = prover_quad_limbs_.begin() + index * num_u32_limbs;
            sink_.is_verifier_quadratic_equal &=
                std::equal(begin,
                           begin + num_u32_limbs,
                           sample_limbs.begin() + i * num_u32_limbs);
        }

        return sink_.is_prover_quadratic_valid &&
               sink_.is_verifier_quadratic_equal;
    }

private:
    webgpu_context& exe_;
    InputArchive& ia_;
    verifier_data_sink& sink_;
    RandomGen code_randgen_, linear_randgen_, quad_randgen_;

    uint64_t input_offset_ = 0;
    randomness_type ksum_;

    std::vector<uint64_t> limbs_;
    std::vector<uint32_t> sampling_indexes_;
    std::vector<uint32_t> host_samplings_;

    std::vector<uint32_t> prover_code_limbs_;
    std::vector<uint32_t> prover_linear_limbs_;
    std::vector<uint32_t> prover_quad_limbs_;

    std::array<webgpu::buffer_view, 3> val_bufs_;
    std::array<webgpu::buffer_view, 3> rand_bufs_;
    std::array<webgpu::buffer_view, 3> sample_bufs_;
    webgpu::buffer_view sha256_ctx_buf_, sha256_digest_buf_;
    webgpu::buffer_view code_buf_, linear_buf_, quad_buf_;
    webgpu::buffer_view tmp1_buf_, tmp2_buf_;

    webgpu::buffer_binding sha256_ctx_binding_;
    std::array<webgpu::buffer_binding, 3> ntt_rand_bindings_;
    std::array<webgpu::buffer_binding, 3> sha256_bindings_;
    std::array<webgpu::buffer_binding, 3> code_bindings_;
    std::array<webgpu::buffer_binding, 3> linear_bindings_;
    std::array<webgpu::buffer_binding, 3> quad_bindings_;
    std::array<webgpu::buffer_binding, 3> mask_bindings_;
    std::array<webgpu::buffer_binding, 3> sampling_bindings_;
};

} // namespace ligero::core::classic
