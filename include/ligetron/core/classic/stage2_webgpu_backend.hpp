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

#include <ligetron/core/classic/instance.hpp>
#include <ligetron/core/classic/types.hpp>
#include <ligetron/core/classic/wire_policy_base.hpp>
#include <ligetron/core/classic/witness.hpp>
#include <ligetron/drbg/aes_ctr.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_pool.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/util/sign.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/webgpu/buffer_view.hpp>

#include <params.hpp>
#include <util/portable_sample.hpp>
#include <wgpu.hpp>
#include <zkp/hash.hpp>
#include <zkp/random.hpp>

namespace ligero::core::classic {

template <ff::FiniteField Field,
          typename RandomGenerator = drbg::aes_ctr_backend>
struct stage2_webgpu_backend : public wire_policy_base<Field, Field> {
    using field_type = Field;
    using base_type  = wire_policy_base<field_type, field_type>;

    using typename base_type::instance_type;
    using typename base_type::quadratic_type;
    using typename base_type::randomness_type;
    using typename base_type::value_type;
    using typename base_type::witness_ptr;
    using typename base_type::witness_type;

    template <typename EncodingRandomSeed, typename RandomSeed>
    stage2_webgpu_backend(webgpu_context& exe,
                          EncodingRandomSeed seed,
                          RandomSeed rand_seed,
                          stage2_data_sink& sink)
        : base_type(seed), exe_(exe), code_randgen_(rand_seed),
          linear_randgen_(rand_seed), quad_randgen_(rand_seed), sink_(sink) {

        // batch_randomness_.resize(params::sample_size);
        const size_t total_limb_size =
            exe_.encoding_size() * ff::field_traits<field_type>::num_u64_limbs;
        limbs_.resize(total_limb_size);
        rand_limbs_.resize(total_limb_size);

        code_buf_   = exe.make_codeword_buffer();
        linear_buf_ = exe.make_codeword_buffer();
        quad_buf_   = exe.make_codeword_buffer();
        tmp1_buf_   = exe.make_codeword_buffer();
        tmp2_buf_   = exe.make_codeword_buffer();

        for (size_t i = 0; i < 3; i++) {
            val_bufs_[i]  = exe_.make_codeword_buffer();
            rand_bufs_[i] = exe_.make_codeword_buffer();

            ntt_bindings_[i]      = exe_.bind_ntt(val_bufs_[i]);
            ntt_rand_bindings_[i] = exe_.bind_ntt(rand_bufs_[i]);

            code_bindings_[i] = exe_.bind_eltwise2(val_bufs_[i], code_buf_);
            linear_bindings_[i] =
                exe_.bind_eltwise3(val_bufs_[i], rand_bufs_[i], linear_buf_);
        }

        // Bindings
        // --------------------------------------------------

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
        std::fill(limbs_.begin(), limbs_.end(), 0u);
        std::fill(rand_limbs_.begin(), rand_limbs_.end(), 0u);

        size_t vpos = 0, rpos = 0;
        for (const auto& wit : view) {
            wit->val().export_limbs(limbs_.begin() + vpos, limbs_.end());
            wit->rand().export_limbs(rand_limbs_.begin() + rpos,
                                     rand_limbs_.end());

            vpos += ff::field_traits<field_type>::num_u64_limbs;
            rpos += ff::field_traits<field_type>::num_u64_limbs;
        }

        exe_.write_buffer_clear(val_bufs_[0], limbs_.data(), limbs_.size());
        exe_.write_buffer_clear(
            rand_bufs_[0], rand_limbs_.data(), rand_limbs_.size());

        exe_.encode_ntt_device(ntt_bindings_[0]);
        exe_.encode_ntt_device(ntt_rand_bindings_[0]);

        update_codeword_test(code_bindings_[0]);
        update_linear_test(linear_bindings_[0]);
    }

    void process_quadratic_view(
        std::span<const quadratic_type> view) final override {
        for (size_t row = 0; row < 3; ++row) {
            size_t vpos = 0, rpos = 0;
            std::fill(limbs_.begin(), limbs_.end(), 0u);
            std::fill(rand_limbs_.begin(), rand_limbs_.end(), 0u);

            for (const auto& quad : view) {
                quad[row]->val().export_limbs(limbs_.begin() + vpos,
                                              limbs_.end());
                quad[row]->rand().export_limbs(rand_limbs_.begin() + rpos,
                                               rand_limbs_.end());
                vpos += ff::field_traits<field_type>::num_u64_limbs;
                rpos += ff::field_traits<field_type>::num_u64_limbs;
            }

            exe_.write_buffer_clear(
                val_bufs_[row], limbs_.data(), limbs_.size());
            exe_.write_buffer_clear(
                rand_bufs_[row], rand_limbs_.data(), rand_limbs_.size());

            exe_.encode_ntt_device(ntt_bindings_[row]);
            exe_.encode_ntt_device(ntt_rand_bindings_[row]);

            update_codeword_test(code_bindings_[row]);
            update_linear_test(linear_bindings_[row]);
        }

        update_quadratic_test();
    }

    void process_code_mask(std::span<const witness_ptr> mask) override {
        this->export_limbs(mask, limbs_);

        exe_.write_buffer_clear(val_bufs_[0], limbs_.data(), limbs_.size());
        exe_.encode_ntt_device(ntt_bindings_[0]);
        exe_.EltwiseAddAssignMod(code_bindings_[0]);
    }

    void process_linear_mask(std::span<const witness_ptr> mask) override {
        this->export_limbs(mask, limbs_);

        exe_.write_buffer_clear(val_bufs_[1], limbs_.data(), limbs_.size());
        exe_.ntt_inverse_2k(ntt_bindings_[1]);
        exe_.ntt_forward_n(ntt_bindings_[1]);
        exe_.EltwiseAddAssignMod(mask_bindings_[1]);
    }

    void process_quadratic_mask(std::span<const witness_ptr> mask) override {
        this->export_limbs(mask, limbs_);

        exe_.write_buffer_clear(val_bufs_[2], limbs_.data(), limbs_.size());
        exe_.ntt_inverse_2k(ntt_bindings_[2]);
        exe_.ntt_forward_n(ntt_bindings_[2]);
        exe_.EltwiseAddAssignMod(mask_bindings_[2]);
    }

    void shutdown() final override {
        sink_.is_codeword_valid  = validate_code();
        sink_.is_linear_valid    = validate_linear();
        sink_.is_quadratic_valid = validate_quadratic();

        auto seed = get_sampling_seed();
        static_assert(sizeof(seed) == 32);
        sink_.sample_seed = std::bit_cast<std::array<uint32_t, 8>>(seed);

        sink_.sample_index   = get_sampling_index(seed);
        sink_.codeword_test  = get_code_limbs();
        sink_.linear_test    = get_linear_limbs();
        sink_.quadratic_test = get_quadratic_limbs();
    }

private:
    auto get_sampling_seed() {
        auto code_limbs   = exe_.template copy_to_host<uint32_t>(code_buf_);
        auto linear_limbs = exe_.template copy_to_host<uint32_t>(linear_buf_);
        auto quad_limbs   = exe_.template copy_to_host<uint32_t>(quad_buf_);

        return vm::zkp::hash<vm::zkp::sha256>(
            code_limbs, linear_limbs, quad_limbs);
    }

    template <typename Seed>
    std::vector<uint32_t> get_sampling_index(Seed seed) {
        vm::zkp::hash_random_engine<vm::zkp::sha256> engine(seed);
        std::vector<uint32_t> lottery_pool(exe_.encoding_size());
        std::vector<uint32_t> sampling_index;

        std::iota(lottery_pool.begin(), lottery_pool.end(), 0);
        vm::portable_sample(lottery_pool.begin(),
                            lottery_pool.end(),
                            std::back_inserter(sampling_index),
                            vm::params::sample_size,
                            engine);
        std::sort(sampling_index.begin(), sampling_index.end());

        assert(sampling_index.size() == vm::params::sample_size);
        return sampling_index;
    }

    std::vector<uint32_t> get_code_limbs() {
        return exe_.template copy_to_host<uint32_t>(code_buf_);
    }

    std::vector<uint32_t> get_linear_limbs() {
        return exe_.template copy_to_host<uint32_t>(linear_buf_);
    }

    std::vector<uint32_t> get_quadratic_limbs() {
        return exe_.template copy_to_host<uint32_t>(quad_buf_);
    }

    bool validate_code() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.copy_buffer_to_buffer(code_buf_, buf);
        exe_.decode_ntt_device(bind);

        auto limbs = exe_.template copy_to_host<uint32_t>(buf);

        // for (size_t i = 0; i < limbs.size(); i++) {
        //     std::cout << i << ", " << limbs[i] << std::endl;
        // }

        const size_t offset =
            exe_.padding_size() * ff::field_traits<field_type>::num_u32_limbs;
        return std::all_of(limbs.cbegin() + offset,
                           limbs.cend(),
                           [](const uint32_t v) { return v == 0; });
    }

    bool validate_linear() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.copy_buffer_to_buffer(linear_buf_, buf);
        exe_.decode_ntt_device(bind);

        auto limbs = exe_.template copy_to_host<uint32_t>(buf);

        field_type tmp;
        field_type acc = ksum_;

        // std::cout << "ksum: " << ksum_ << std::endl;

        for (size_t i = 0; i < exe_.message_size(); i++) {
            tmp.import_limbs(
                limbs.begin() + i * ff::field_traits<field_type>::num_u32_limbs,
                limbs.end());

            // std::cout << i << ": " << tmp << std::endl;
            field_type::add(acc, acc, tmp);
        }

        // std::cout << "acc: " << acc << std::endl;
        return acc == field_type{0u};
    }

    bool validate_quadratic() {
        auto buf  = exe_.make_codeword_buffer();
        auto bind = exe_.bind_ntt(buf);

        exe_.copy_buffer_to_buffer(quad_buf_, buf);
        exe_.decode_ntt_device(bind);

        auto limbs = exe_.template copy_to_host<uint32_t>(buf);
        return std::all_of(limbs.begin(),
                           limbs.begin() +
                               exe_.message_size() *
                                   ff::field_traits<field_type>::num_u32_limbs,
                           [](uint32_t v) { return v == 0; });
    }

    void update_codeword_test(webgpu::buffer_binding bind) {
        auto r = this->acquire_field();
        r->import_limbs(
            code_randgen_
                .template next<uint64_t,
                               ff::field_traits<field_type>::num_u64_limbs>());

        exe_.EltwiseFMAMod(bind, r->data());
    }

    void update_linear_test(webgpu::buffer_binding bind) {
        exe_.EltwiseFMAMod(bind);
    }

    void update_quadratic_test() {
        auto r = this->acquire_field();
        r->import_limbs(
            quad_randgen_
                .template next<uint64_t,
                               ff::field_traits<field_type>::num_u64_limbs>());

        exe_.EltwiseMultMod(quad_bindings_[0]);
        exe_.EltwiseSubMod(quad_bindings_[1]);
        exe_.EltwiseFMAMod(quad_bindings_[2], r->data());
    }

private:
    webgpu_context& exe_;
    RandomGenerator code_randgen_, linear_randgen_, quad_randgen_;
    stage2_data_sink& sink_;

    std::vector<uint64_t> limbs_, rand_limbs_;
    size_t num_equal_gates_ = 0, num_mul_gates_ = 0;

    randomness_type ksum_;

    std::array<webgpu::buffer_view, 3> val_bufs_;
    std::array<webgpu::buffer_view, 3> rand_bufs_;
    webgpu::buffer_view code_buf_, linear_buf_, quad_buf_;
    webgpu::buffer_view tmp1_buf_, tmp2_buf_;

    std::array<webgpu::buffer_binding, 3> ntt_bindings_;
    std::array<webgpu::buffer_binding, 3> ntt_rand_bindings_;
    std::array<webgpu::buffer_binding, 3> code_bindings_;
    std::array<webgpu::buffer_binding, 3> linear_bindings_;
    std::array<webgpu::buffer_binding, 3> quad_bindings_;
    std::array<webgpu::buffer_binding, 3> mask_bindings_;
};

} // namespace ligero::core::classic
