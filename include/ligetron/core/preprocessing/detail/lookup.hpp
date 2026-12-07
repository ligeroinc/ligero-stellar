/*
 * Copyright (C) 2023-2026 Ligero, Inc.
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

#include <array>
#include <cassert>
#include <cstdint>
#include <ranges>
#include <span>
#include <vector>

#include <ligetron/core/preprocessing/common.hpp>
#include <ligetron/core/preprocessing/detail/modexp.hpp>
#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>

#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

template <ff::FiniteField Fp>
struct lookup_impl {
    static constexpr size_t num_u64_limbs = ff::field_traits<Fp>::num_u64_limbs;

    lookup_impl() : ctx_(nullptr) {}

    // Expect 8 output buffers
    // Row[0]: X - iA - (r^i)B - (cnt_i)C
    // Row[1]: X - iA - (r^i)B - (cnt_i + 1)C
    // Row[2]: X - jA - (s^j)B - (cnt_j)C - D
    // Row[3]: X - jA - (s^j)B - (cnt_j + 1)C - D
    // Row[4]: mul(row[0], row[2])
    // Row[5]: mul(row[1], row[3])
    // Row[6]: mul(row[6], row[4]), initialized to 1
    // Row[7]: mul(row[7], row[5]), initialized to 1
    void init(webgpu_context& ctx, const lookup_randomness<Fp>& rand,
              std::vector<webgpu::buffer_view> out);

    template <typename Row>
    void run(const Row& row);

    /**
     * Closes the two lookup telescopes using ordinary lookup-factor rows.
     *
     * For every (index, terminal_count), the left row uses terminal_count and
     * the right row uses 1. R and S entries are independent so either side may
     * occupy fewer lanes in the batch.
     */
    template <std::ranges::forward_range REntries, std::ranges::forward_range SEntries>
    void run_balance(REntries&& r_entries, SEntries&& s_entries);

private:
    void clear_input_limbs();
    void load_r_base();
    void load_s_base();
    void run_r_rows();
    void run_s_rows();
    void run_balancing_r_rows();
    void run_balancing_s_rows();
    void run_multiplication_rows();
    void pad_factor_rows(std::span<const size_t> rows, size_t active_count);
    void run_accumulation_rows();

private:
    webgpu_context* ctx_;

    modexp rpowm_, spowm_;

    std::vector<uint32_t> limbs_u32_i_, limbs_u32_j_;
    std::vector<uint64_t> limbs_bn_i_, limbs_bn_j_, limbs_bn_cnti_, limbs_bn_cntj_;

    // Buffers to hold the constant values X, A, B, C, D
    webgpu::buffer_view buf_X_, buf_A_, buf_B_, buf_C_, buf_D_;
    webgpu::buffer_view buf_u32_, buf_bn_;
    // Common buffers to hold any intermediate results
    webgpu::buffer_view buf_A_out_, buf_B_out_, buf_C_out_, buf_r_base_;
    // Output buffers
    std::vector<webgpu::buffer_view> buf_out_;

    webgpu::buffer_binding bind_A_, bind_C_;

    // Bindings for R rows
    webgpu::buffer_binding bind_XA_out0_, bind_out0B_out1_, bind_out1C_out0_, bind_out0C_out1_;
    webgpu::buffer_binding bind_rbaseC_out1_;
    // Bindings for S rows
    webgpu::buffer_binding bind_XA_out2_, bind_out2B_out3_, bind_out3D_out4_;
    webgpu::buffer_binding bind_out4C_out2_, bind_out2C_out3_, bind_out4C_out3_;
    // Bindings for multiplication
    webgpu::buffer_binding bind_out02_out4_, bind_out13_out5_;
    webgpu::buffer_binding bind_lhs_, bind_rhs_;
};

template <ff::FiniteField Fp>
void lookup_impl<Fp>::init(webgpu_context& ctx, const lookup_randomness<Fp>& rand,
                           std::vector<webgpu::buffer_view> out) {
    ctx_ = &ctx;
    assert(out.size() == 8);
    for (size_t i = 0; i < 8; i++) {
        buf_out_.push_back(
            out[i].template slice<uint64_t>(0, ctx_->message_size() * num_u64_limbs));
    }

    // Preallocate host-side buffers
    limbs_u32_i_.resize(ctx_->message_size());
    limbs_u32_j_.resize(ctx_->message_size());
    limbs_bn_i_.resize(ctx_->message_size() * num_u64_limbs);
    limbs_bn_j_.resize(ctx_->message_size() * num_u64_limbs);
    limbs_bn_cnti_.resize(ctx_->message_size() * num_u64_limbs);
    limbs_bn_cntj_.resize(ctx_->message_size() * num_u64_limbs);

    buf_X_ = ctx_->make_message_buffer();
    buf_A_ = ctx_->make_message_buffer();
    buf_B_ = ctx_->make_message_buffer();
    buf_C_ = ctx_->make_message_buffer();
    buf_D_ = ctx_->make_message_buffer();

    buf_u32_ = ctx_->make_device_buffer(ctx_->message_size() * sizeof(uint32_t));
    buf_bn_ = ctx_->make_message_buffer();

    buf_A_out_ = ctx_->make_message_buffer();
    buf_B_out_ = ctx_->make_message_buffer();
    buf_C_out_ = ctx_->make_message_buffer();
    buf_r_base_ = ctx_->make_message_buffer();

    // Binding for computing
    bind_A_ = ctx_->bind_eltwise3(buf_bn_, buf_A_, buf_A_out_);
    bind_C_ = ctx_->bind_eltwise3(buf_bn_, buf_C_, buf_C_out_);

    bind_XA_out0_ = ctx_->bind_eltwise3(buf_X_, buf_A_out_, buf_out_[0]);
    bind_out0B_out1_ = ctx_->bind_eltwise3(buf_out_[0], buf_B_out_, buf_out_[1]);
    bind_out1C_out0_ = ctx_->bind_eltwise3(buf_out_[1], buf_C_out_, buf_out_[0]);
    bind_out0C_out1_ = ctx_->bind_eltwise3(buf_out_[0], buf_C_, buf_out_[1]);
    bind_rbaseC_out1_ = ctx_->bind_eltwise3(buf_r_base_, buf_C_, buf_out_[1]);

    bind_XA_out2_ = ctx_->bind_eltwise3(buf_X_, buf_A_out_, buf_out_[2]);
    bind_out2B_out3_ = ctx_->bind_eltwise3(buf_out_[2], buf_B_out_, buf_out_[3]);
    bind_out3D_out4_ = ctx_->bind_eltwise3(buf_out_[3], buf_D_, buf_out_[4]);
    bind_out4C_out2_ = ctx_->bind_eltwise3(buf_out_[4], buf_C_out_, buf_out_[2]);
    bind_out2C_out3_ = ctx_->bind_eltwise3(buf_out_[2], buf_C_, buf_out_[3]);
    bind_out4C_out3_ = ctx_->bind_eltwise3(buf_out_[4], buf_C_, buf_out_[3]);

    bind_out02_out4_ = ctx_->bind_eltwise3(buf_out_[0], buf_out_[2], buf_out_[4]);
    bind_out13_out5_ = ctx_->bind_eltwise3(buf_out_[1], buf_out_[3], buf_out_[5]);

    bind_lhs_ = ctx_->bind_eltwise2(buf_out_[4], buf_out_[6]);
    bind_rhs_ = ctx_->bind_eltwise2(buf_out_[5], buf_out_[7]);

    // Write X, A, B, C, D to buffers
    const size_t count = ctx_->message_size();
    ctx_->write_limbs(buf_X_, rand.X.data(), count);
    ctx_->write_limbs(buf_A_, rand.A.data(), count);
    ctx_->write_limbs(buf_B_, rand.B.data(), count);
    ctx_->write_limbs(buf_C_, rand.C.data(), count);
    ctx_->write_limbs(buf_D_, rand.D.data(), count);

    // Initialize accumulator buf[6] and buf[7] to 1
    {
        mpz_class one{1u};
        ctx_->write_limbs(buf_out_[6], one, count);
        ctx_->write_limbs(buf_out_[7], one, count);
    }

    rpowm_.init(ctx, rand.r, buf_u32_, buf_B_, buf_B_out_);
    spowm_.init(ctx, rand.s, buf_u32_, buf_B_, buf_B_out_);
}

template <ff::FiniteField Fp>
template <typename Row>
void lookup_impl<Fp>::run(const Row& row) {
    clear_input_limbs();

    constexpr size_t num_u64_limbs = ff::field_traits<Fp>::num_u64_limbs;
    for (size_t idx = 0; idx < row.size(); idx++) {
        const auto& curr = row[idx];
        limbs_u32_i_[idx] = curr->exp;
        limbs_u32_j_[idx] = curr->col;

        limbs_bn_i_[idx * num_u64_limbs] = curr->exp;
        limbs_bn_j_[idx * num_u64_limbs] = curr->col;
        limbs_bn_cnti_[idx * num_u64_limbs] = curr->exp_count;
        limbs_bn_cntj_[idx * num_u64_limbs] = curr->col_count;
    }

    run_r_rows();
    run_s_rows();
    pad_factor_rows(std::array<size_t, 4>{0, 1, 2, 3}, row.size());
    run_multiplication_rows();
    run_accumulation_rows();
}

template <ff::FiniteField Fp>
template <std::ranges::forward_range REntries, std::ranges::forward_range SEntries>
void lookup_impl<Fp>::run_balance(REntries&& r_entries, SEntries&& s_entries) {
    clear_input_limbs();

    size_t r_active_count = 0;
    for (const auto& [index, terminal_count] : r_entries) {
        limbs_u32_i_[r_active_count] = index;
        limbs_bn_i_[r_active_count * num_u64_limbs] = index;
        limbs_bn_cnti_[r_active_count * num_u64_limbs] = terminal_count;
        ++r_active_count;
    }
    size_t s_active_count = 0;
    for (const auto& [column, terminal_count] : s_entries) {
        limbs_u32_j_[s_active_count] = column;
        limbs_bn_j_[s_active_count * num_u64_limbs] = column;
        limbs_bn_cntj_[s_active_count * num_u64_limbs] = terminal_count;
        ++s_active_count;
    }

    run_balancing_r_rows();
    run_balancing_s_rows();
    pad_factor_rows(std::array<size_t, 2>{0, 1}, r_active_count);
    pad_factor_rows(std::array<size_t, 2>{2, 3}, s_active_count);
    run_multiplication_rows();
    run_accumulation_rows();
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::clear_input_limbs() {
    std::ranges::fill(limbs_u32_i_, 0u);
    std::ranges::fill(limbs_u32_j_, 0u);
    std::ranges::fill(limbs_bn_i_, 0u);
    std::ranges::fill(limbs_bn_j_, 0u);
    std::ranges::fill(limbs_bn_cnti_, 0u);
    std::ranges::fill(limbs_bn_cntj_, 0u);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::load_r_base() {
    // Step 1: compute A_out = A * i mod p
    ctx_->write_buffer_clear(buf_bn_, limbs_bn_i_.data(), limbs_bn_i_.size());
    ctx_->EltwiseMultMod(bind_A_);

    // Step 2: compute B_out = B * r^i mod p
    ctx_->write_buffer_clear(buf_u32_, limbs_u32_i_.data(), limbs_u32_i_.size());
    rpowm_.mul_powm();

    // Step 3: compute out[0] = X - A_out mod p
    ctx_->EltwiseSubMod(bind_XA_out0_);

    // Step 4: compute out[1] = out[0] - B_out mod p
    //         Now out[1] = X - iA - (r^i)B mod p
    ctx_->EltwiseSubMod(bind_out0B_out1_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_r_rows() {
    load_r_base();

    // Compute C_out = C * cnt_i mod p
    ctx_->write_buffer_clear(buf_bn_, limbs_bn_cnti_.data(), limbs_bn_cnti_.size());
    ctx_->EltwiseMultMod(bind_C_);

    // Compute out[0] = out[1] - C_out mod p
    //         Now out[0] = X - iA - (r^i)B - (cnt_i)C mod p
    ctx_->EltwiseSubMod(bind_out1C_out0_);

    // Compute out[1] = out[0] - C mod p
    //         Now out[1] = X - iA - (r^i)B - (cnt_i + 1)C mod p
    ctx_->EltwiseSubMod(bind_out0C_out1_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_balancing_r_rows() {
    load_r_base();
    ctx_->copy_buffer_to_buffer(buf_out_[1], buf_r_base_);

    ctx_->write_buffer_clear(buf_bn_, limbs_bn_cnti_.data(), limbs_bn_cnti_.size());
    ctx_->EltwiseMultMod(bind_C_);

    // The left factor closes the count chain at terminal_count; the right
    // factor opens it at count 1.
    ctx_->EltwiseSubMod(bind_out1C_out0_);
    ctx_->EltwiseSubMod(bind_rbaseC_out1_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::load_s_base() {
    // Step 1: compute A_out = jA mod p
    ctx_->write_buffer_clear(buf_bn_, limbs_bn_j_.data(), limbs_bn_j_.size());
    ctx_->EltwiseMultMod(bind_A_);

    // Step 2: compute B_out = B * s^j mod p
    ctx_->write_buffer_clear(buf_u32_, limbs_u32_j_.data(), limbs_u32_j_.size());
    spowm_.mul_powm();

    // Step 3: compute out[2] = X - A_out mod p
    ctx_->EltwiseSubMod(bind_XA_out2_);

    // Step 4: compute out[3] = out[2] - B_out mod p
    ctx_->EltwiseSubMod(bind_out2B_out3_);

    // Step 5: compute out[4] = out[3] - D mod p
    //         Now out[4] = X - jA - (s^j)B - D mod p
    ctx_->EltwiseSubMod(bind_out3D_out4_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_s_rows() {
    load_s_base();

    // Compute C_out = C * cnt_j mod p
    ctx_->write_buffer_clear(buf_bn_, limbs_bn_cntj_.data(), limbs_bn_cntj_.size());
    ctx_->EltwiseMultMod(bind_C_);

    // Compute out[2] = out[4] - C_out mod p
    //         Now out[2] = X - jA - (s^j)B - (cnt_j)C - D mod p
    ctx_->EltwiseSubMod(bind_out4C_out2_);

    // Compute out[3] = out[2] - C mod p
    //         Now out[3] = X - jA - (s^j)B - (cnt_j + 1)C - D mod p
    ctx_->EltwiseSubMod(bind_out2C_out3_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_balancing_s_rows() {
    load_s_base();

    ctx_->write_buffer_clear(buf_bn_, limbs_bn_cntj_.data(), limbs_bn_cntj_.size());
    ctx_->EltwiseMultMod(bind_C_);

    // As for R, close the left count chain and open the right chain at 1.
    ctx_->EltwiseSubMod(bind_out4C_out2_);
    ctx_->EltwiseSubMod(bind_out4C_out3_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_multiplication_rows() {
    // Multiply out[0] and out[2] and place it into out[4]
    ctx_->EltwiseMultMod(bind_out02_out4_);
    // Multiply out[1] and out[3] and place it into out[5]
    ctx_->EltwiseMultMod(bind_out13_out5_);
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::pad_factor_rows(std::span<const size_t> rows, size_t active_count) {
    assert(active_count <= ctx_->message_size());
    if (active_count == ctx_->message_size()) {
        return;
    }

    // A zero-filled entry is not neutral. For i=j=cnt_i=cnt_j=0:
    //   row[0] = X-B,     row[1] = X-B-C,
    //   row[2] = X-B-D,   row[3] = X-B-C-D.
    // It contributes (X-B)(X-B-D) to the LHS and
    // (X-B-C)(X-B-C-D) to the RHS, which do not generally cancel. Inactive
    // lanes must therefore be identities before rows 4/5 are computed.
    const size_t padding_count = ctx_->message_size() - active_count;
    const size_t padding_offset = active_count * num_u64_limbs;
    const mpz_class one{1u};

    for (const size_t row : rows) {
        ctx_->write_limbs(buf_out_[row].template slice<uint64_t>(padding_offset), one,
                          padding_count);
    }
}

template <ff::FiniteField Fp>
void lookup_impl<Fp>::run_accumulation_rows() {
    // Accumulate LHS, RHS
    ctx_->EltwiseMultAssignMod(bind_lhs_);
    ctx_->EltwiseMultAssignMod(bind_rhs_);
}

} // namespace ligero::core::preprocessing::detail
