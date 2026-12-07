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

#include <memory>
#include <type_traits>
#include <array>

#include <webgpu/webgpu.h>

#include <ligetron/ff/concepts.hpp>
#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/webgpu/buffer_view.hpp>
#include <ligetron/webgpu/common.hpp>
#include <ligetron/webgpu/device_bignum.hpp>
#include <ligetron/webgpu/device_context.hpp>

namespace ligero {
namespace webgpu {

template <typename Bignum>
struct alignas(256) ntt_config {
    struct nothing {};

    Bignum N_inv;
    uint32_t N;
    uint32_t log2N;
    uint32_t M;
    uint32_t iter;

    // Pad the structure to be 64 bytes
    [[no_unique_address]]
    std::conditional_t<(sizeof(Bignum) + 16) % 256 == 0,
                       nothing,
                       uint8_t[256 - ((sizeof(Bignum) + 16) % 256)]> _padding;
};

struct ntt_context_base {
    virtual ~ntt_context_base() = default;

    webgpu::buffer_binding bind_ntt(buffer_view buf);

    void ntt_forward_kernel(WGPUComputePassEncoder pass,
                            std::vector<webgpu::buffer_binding>& config,
                            webgpu::buffer_binding bind,
                            size_t N);
    void ntt_inverse_kernel(WGPUComputePassEncoder pass,
                            std::vector<webgpu::buffer_binding>& config,
                            webgpu::buffer_binding bind,
                            size_t N);

    void ntt_forward_k(webgpu::buffer_binding bind);
    void ntt_forward_2k(webgpu::buffer_binding bind);
    void ntt_forward_n(webgpu::buffer_binding bind);

    void ntt_inverse_k(webgpu::buffer_binding bind);
    void ntt_inverse_2k(webgpu::buffer_binding bind);
    void ntt_inverse_n(webgpu::buffer_binding bind);

    void encode_ntt_device(webgpu::buffer_binding msg);
    void decode_ntt_device(webgpu::buffer_binding code);

protected:
    ntt_context_base(device_context *device, uint32_t degree);

    void init_buffer(size_t bignum_size, size_t config_size);
    void init_layout();
    void init_pipeline(WGPUShaderModule shader);

protected:
    device_context *device_ = nullptr;

    uint32_t degree_;
    uint32_t iterations_;

    util::resource_ptr<bindgroup_layout> bgl_config_;
    util::resource_ptr<bindgroup_layout> bgl_compute_;

    util::resource_ptr<compute_pipeline> ppl_forward_;
    util::resource_ptr<compute_pipeline> ppl_inverse_;
    util::resource_ptr<compute_pipeline> ppl_forward_shared_;
    util::resource_ptr<compute_pipeline> ppl_inverse_shared_;
    util::resource_ptr<compute_pipeline> ppl_bit_reverse_;
    util::resource_ptr<compute_pipeline> ppl_adjust_inverse_;
    util::resource_ptr<compute_pipeline> ppl_reduce_;
    util::resource_ptr<compute_pipeline> ppl_fold_;
    util::resource_ptr<compute_pipeline> ppl_coset_;

    std::vector<buffer_binding> forward_bindings_;
    std::vector<buffer_binding> inverse_bindings_;

    buffer_view config_;
    std::vector<buffer_view> omegas_;
    std::vector<buffer_view> inv_omegas_;
};

template <typename Bignum>
struct ntt_context : public ntt_context_base {
    using device_bignum_type = Bignum;

    ntt_context(device_context *device,
                WGPUShaderModule shader,
                size_t degree,
                const mpz_class& nth_root,
                const mpz_class& p);

    buffer_binding bind_buffer(buffer_view buf);
    void set_coset(const mpz_class& shift,const mpz_class& p);
    void coset_kernel(WGPUComputePassEncoder pass,buffer_binding bind,
                      size_t workgroups,size_t rows,bool inverse=false);
    std::array<buffer_view,2> coset_factors_;
    std::array<buffer_binding,2> coset_bindings_;

    void forward_kernel(WGPUComputePassEncoder pass,
                        buffer_binding bind,
                        size_t num_workgroups,
                        size_t row_count = 1);
    void inverse_kernel(WGPUComputePassEncoder pass,
                        buffer_binding bind,
                        size_t num_workgroups,
                        size_t row_count = 1);
    void fold_kernel(WGPUComputePassEncoder pass,
                     buffer_binding bind,
                     size_t num_workgroups);

    void forward(buffer_binding bind, size_t num_workgroups);
    void inverse(buffer_binding bind, size_t num_workgroups);
    void fold(buffer_binding bind, size_t num_workgroups);

private:
    void init(WGPUShaderModule shader,
              const mpz_class& nth_root,
              const mpz_class& p);
    void init_config(const mpz_class& root, const mpz_class& p);
    void init_binding();
    void precompute_omegas(std::span<buffer_view> out,
                           const mpz_class& root,
                           const mpz_class& p);
};

extern template struct ntt_context<device_uint256_t>;

using ntt_uint256_context = ntt_context<device_uint256_t>;

} // namespace webgpu
} // namespace ligero
