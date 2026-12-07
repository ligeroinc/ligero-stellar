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

#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/ff/concepts.hpp>
#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

struct modexp {
    modexp();

    template <ff::FiniteField Fp>
    void init(webgpu_context& ctx, const Fp& base,
              webgpu::buffer_view exp, webgpu::buffer_view out);

    template <ff::FiniteField Fp>
    void init(webgpu_context& ctx, const Fp& base,
              webgpu::buffer_view exp, webgpu::buffer_view coeff, webgpu::buffer_view out);
    
    void powm();
    void mul_powm();
    void mac_powm();
    void shutdown();

private:
    webgpu_context* ctx_;

    webgpu::buffer_view precomp_buf_;
    webgpu::buffer_binding precomp_binding_;
    webgpu::buffer_binding powm2_binding_, powm3_binding_;
};

template <ff::FiniteField Fp>
void modexp::init(webgpu_context& ctx, const Fp& base,
                  webgpu::buffer_view exp, webgpu::buffer_view out)
{
    ctx_ = &ctx;

    precomp_buf_     = ctx_->powmod_make_precompute(base.data(), Fp::modulus()); 
    precomp_binding_ = ctx_->bind_powmod_precompute(precomp_buf_);
    powm2_binding_   = ctx_->bind_powmod(exp, out);
}

template <ff::FiniteField Fp>
void modexp::init(webgpu_context& ctx, const Fp& base,
                  webgpu::buffer_view exp, webgpu::buffer_view coeff, webgpu::buffer_view out)
{
    ctx_ = &ctx;

    precomp_buf_     = ctx_->powmod_make_precompute(base.data(), Fp::modulus()); 
    precomp_binding_ = ctx_->bind_powmod_precompute(precomp_buf_);
    powm2_binding_   = ctx_->bind_powmod(exp, out);
    powm3_binding_   = ctx_->bind_powmod(exp, coeff, out);
}

} // namespace ligero::core::preprocessing::detail
