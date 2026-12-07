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

#include <ligetron/webgpu/buffer_binding.hpp>
#include <webgpu/webgpu.h>
#include <wgpu.hpp>
#include <stdexcept>

namespace ligero {

using namespace webgpu;

webgpu_context::webgpu_context() {}

webgpu_context::~webgpu_context() {
    device_synchronize();

    if (ntt_shader_) {
        wgpuShaderModuleRelease(ntt_shader_);
        ntt_shader_ = nullptr;
    }
    if (sha_shader_) {
        wgpuShaderModuleRelease(sha_shader_);
        sha_shader_ = nullptr;
    }

    if (scalar_layout_) {
        wgpuBindGroupLayoutRelease(scalar_layout_);
        scalar_layout_ = nullptr;
    }
    if (eltwise_layout2_) {
        wgpuBindGroupLayoutRelease(eltwise_layout2_);
        eltwise_layout2_ = nullptr;
    }
    if (eltwise_layout3_) {
        wgpuBindGroupLayoutRelease(eltwise_layout3_);
        eltwise_layout3_ = nullptr;
    }
    if (sha256_context_layout_) {
        wgpuBindGroupLayoutRelease(sha256_context_layout_);
        sha256_context_layout_ = nullptr;
    }
    if (sha256_buffer_layout_) {
        wgpuBindGroupLayoutRelease(sha256_buffer_layout_);
        sha256_buffer_layout_ = nullptr;
    }
    if (sampling_layout_) {
        wgpuBindGroupLayoutRelease(sampling_layout_);
        sampling_layout_ = nullptr;
    }

    if (eltwise_addmod_) {
        wgpuComputePipelineRelease(eltwise_addmod_);
        eltwise_addmod_ = nullptr;
    }
    if (eltwise_submod_) {
        wgpuComputePipelineRelease(eltwise_submod_);
        eltwise_submod_ = nullptr;
    }
    if (eltwise_mulmod_) {
        wgpuComputePipelineRelease(eltwise_mulmod_);
        eltwise_mulmod_ = nullptr;
    }
    if (eltwise_divmod_) {
        wgpuComputePipelineRelease(eltwise_divmod_);
        eltwise_divmod_ = nullptr;
    }
    if (eltwise_addcmod_) {
        wgpuComputePipelineRelease(eltwise_addcmod_);
        eltwise_addcmod_ = nullptr;
    }
    if (eltwise_subcmod_) {
        wgpuComputePipelineRelease(eltwise_subcmod_);
        eltwise_subcmod_ = nullptr;
    }
    if (eltwise_csubmod_) {
        wgpuComputePipelineRelease(eltwise_csubmod_);
        eltwise_csubmod_ = nullptr;
    }
    if (eltwise_mulcmod_) {
        wgpuComputePipelineRelease(eltwise_mulcmod_);
        eltwise_mulcmod_ = nullptr;
    }
    if (eltwise_montmul_) {
        wgpuComputePipelineRelease(eltwise_montmul_);
        eltwise_montmul_ = nullptr;
    }
    if (eltwise_bit_decompose_) {
        wgpuComputePipelineRelease(eltwise_bit_decompose_);
        eltwise_bit_decompose_ = nullptr;
    }
    if (eltwise_fma_) {
        wgpuComputePipelineRelease(eltwise_fma_);
        eltwise_fma_ = nullptr;
    }
    if (eltwise_fmac_) {
        wgpuComputePipelineRelease(eltwise_fmac_);
        eltwise_fmac_ = nullptr;
    }
    if (eltwise_addassignmod_) {
        wgpuComputePipelineRelease(eltwise_addassignmod_);
        eltwise_addassignmod_ = nullptr;
    }

    if (sha256_init_) {
        wgpuComputePipelineRelease(sha256_init_);
        sha256_init_ = nullptr;
    }
    if (sha256_update_) {
        wgpuComputePipelineRelease(sha256_update_);
        sha256_update_ = nullptr;
    }
    if (sha256_final_) {
        wgpuComputePipelineRelease(sha256_final_);
        sha256_final_ = nullptr;
    }

    if (sampling_gather_) {
        wgpuComputePipelineRelease(sampling_gather_);
        sampling_gather_ = nullptr;
    }
}

void webgpu_context::webgpu_init(size_t num_hardware_cores,
                                 fs::path shader_root_path) {
    device_init();

    num_hardware_cores_     = num_hardware_cores;
    num_default_workgroups_ = calc_blocks(num_hardware_cores_, workgroup_size);

    if (num_hardware_cores < workgroup_size) {
        LIGERO_LOG_WARNING << std::format(
            "Hardware cores hint {} less than workgroup size {}, round up",
            num_hardware_cores,
            workgroup_size);
    }

    if (shader_root_path.empty()) {
        shader_root_path_ = fs::current_path() / "shader";
    } else {
        shader_root_path_ = shader_root_path;
    }
}

[[deprecated]]
void webgpu_context::ntt_init(uint32_t origin_size,
                              uint32_t padded_size,
                              uint32_t code_size,
                              const mpz_class& p,
                              const mpz_class& barrett_factor,
                              const mpz_class& root_k,
                              const mpz_class& root_2k,
                              const mpz_class& root_n) {

    return ntt_init(
        origin_size, padded_size, code_size, p, root_k, root_2k, root_n);
}

void webgpu_context::ntt_init(uint32_t origin_size,
                              uint32_t padded_size,
                              uint32_t code_size,
                              const mpz_class& p,
                              const mpz_class& root_k,
                              const mpz_class& root_2k,
                              const mpz_class& root_n) {

    size_l_ = origin_size;
    size_k_ = padded_size;
    size_n_ = code_size;
    encoding_coset_ = false;

    ntt_shader_ =
        webgpu::load_shader(device_, shader_root_path_ / "bignum.wgsl");

    ntt_k_ctx_ = std::make_unique<ntt_context<device_bignum_type>>(
        this, ntt_shader_, padded_size, root_k, p);
    ntt_2k_ctx_ = std::make_unique<ntt_context<device_bignum_type>>(
        this, ntt_shader_, padded_size * 2, root_2k, p);
    ntt_n_ctx_ = std::make_unique<ntt_context<device_bignum_type>>(
        this, ntt_shader_, code_size, root_n, p);

    // ntt_init_constants(origin_size, padded_size, code_size);
    // ntt_init_buffer();
    // ntt_init_layouts();
    // ntt_init_pipelines();
    // ntt_init_config(p, barrett_factor, root_k, root_2k, root_n);

    // layouts
    // --------------------------------------------------
    {
        WGPUBindGroupLayoutEntry eltwise_bindings[2] = {
            {
                .binding    = 1,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 4,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type             = WGPUBufferBindingType_Storage,
                        .hasDynamicOffset = true},
            },
        };

        WGPUBindGroupLayoutDescriptor eltwise_desc{
            .label      = {"Bignum::eltwise_buffer2", WGPU_STRLEN},
            .entryCount = 2,
            .entries    = eltwise_bindings,
        };

        eltwise_layout2_ =
            wgpuDeviceCreateBindGroupLayout(device_, &eltwise_desc);
    }

    {
        WGPUBindGroupLayoutEntry eltwise_bindings[3] = {
            {
                .binding    = 1,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 2,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 4,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type             = WGPUBufferBindingType_Storage,
                        .hasDynamicOffset = true},
            },
        };

        WGPUBindGroupLayoutDescriptor eltwise_desc{
            .label      = {"Bignum::eltwise3_buffer3", WGPU_STRLEN},
            .entryCount = 3,
            .entries    = eltwise_bindings,
        };

        eltwise_layout3_ =
            wgpuDeviceCreateBindGroupLayout(device_, &eltwise_desc);
    }

    {
        WGPUBindGroupLayoutEntry eltwise_bindings[4] = {
            {
                .binding    = 1,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 2,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 3,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage,
                        .hasDynamicOffset = true},
            },
            {
                .binding    = 4,
                .visibility = WGPUShaderStage_Compute,
                .buffer{.type             = WGPUBufferBindingType_Storage,
                        .hasDynamicOffset = true},
            },
        };

        WGPUBindGroupLayoutDescriptor eltwise_desc{
            .label      = {"Bignum::eltwise4_buffer", WGPU_STRLEN},
            .entryCount = 4,
            .entries    = eltwise_bindings,
        };

        eltwise_layout4_ =
            wgpuDeviceCreateBindGroupLayout(device_, &eltwise_desc);
    }

    {
        WGPUBindGroupLayoutEntry scalar_binding{
            .binding    = 2,
            .visibility = WGPUShaderStage_Compute,
            .buffer{
                .type = WGPUBufferBindingType_Uniform,
            }};

        WGPUBindGroupLayoutDescriptor desc{
            .label      = {"Bignum::input_scalar", WGPU_STRLEN},
            .entryCount = 1,
            .entries    = &scalar_binding,
        };

        scalar_layout_ = wgpuDeviceCreateBindGroupLayout(device_, &desc);
    }

    // eltwise pipelines
    // --------------------------------------------------
    {
        WGPUBindGroupLayout eltwise2_binds[1] = {
            eltwise_layout2_,
        };

        WGPUBindGroupLayout eltwise3_binds[1] = {
            eltwise_layout3_,
        };

        WGPUBindGroupLayout eltwise2_scalar_binds[2] = {
            eltwise_layout2_,
            scalar_layout_
        };
        
        WGPUBindGroupLayout eltwise4_scalar_binds[2] = {
            eltwise_layout4_,
            scalar_layout_
        };

        WGPUPipelineLayoutDescriptor pipelineDesc{
            .bindGroupLayoutCount = 1,
        };

        pipelineDesc.bindGroupLayouts = eltwise2_binds;
        WGPUPipelineLayout eltwise2_pipeline_layout =
            wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

        pipelineDesc.bindGroupLayouts = eltwise3_binds;
        WGPUPipelineLayout eltwise3_pipeline_layout =
            wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

        pipelineDesc.bindGroupLayoutCount = 2;
        pipelineDesc.bindGroupLayouts = eltwise2_scalar_binds;
        WGPUPipelineLayout eltwise2_scalar_pipeline_layout =
            wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

        pipelineDesc.bindGroupLayoutCount = 2;
        pipelineDesc.bindGroupLayouts = eltwise4_scalar_binds;
        WGPUPipelineLayout eltwise4_scalar_pipeline_layout =
            wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

        {
            WGPUComputePipelineDescriptor eltwise_desc{
                .layout = eltwise3_pipeline_layout,
                .compute{
                    .module = ntt_shader_,
                }};

            eltwise_desc.compute.entryPoint = {"EltwiseAddMod", WGPU_STRLEN};
            eltwise_addmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint = {"EltwiseSubMod", WGPU_STRLEN};
            eltwise_submod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint = {"EltwiseMultMod", WGPU_STRLEN};
            eltwise_mulmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint = {"EltwiseDivMod", WGPU_STRLEN};
            eltwise_divmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint = {"EltwiseFMAMod", WGPU_STRLEN};
            eltwise_fma_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);
        }

        {
            WGPUComputePipelineDescriptor eltwise_desc{
                .layout = eltwise2_pipeline_layout,
                .compute{
                    .module = ntt_shader_,
                }};

            eltwise_desc.compute.entryPoint =
                {"EltwiseAddAssignMod", WGPU_STRLEN};
            eltwise_addassignmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseMultAssignMod", WGPU_STRLEN};
            eltwise_mulassignmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);
        }

        {
            WGPUComputePipelineDescriptor eltwise_desc{
                .layout = eltwise2_scalar_pipeline_layout,
                .compute{
                    .module = ntt_shader_,
                }};

            eltwise_desc.compute.entryPoint =
                {"EltwiseBitDecompose", WGPU_STRLEN};
            eltwise_bit_decompose_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseAddConstantMod", WGPU_STRLEN};
            eltwise_addcmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseSubConstantMod", WGPU_STRLEN};
            eltwise_subcmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseConstantSubMod", WGPU_STRLEN};
            eltwise_csubmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseMultConstantMod", WGPU_STRLEN};
            eltwise_mulcmod_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseMontMultConstantMod", WGPU_STRLEN};
            eltwise_montmul_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);

            eltwise_desc.compute.entryPoint =
                {"EltwiseFMAConstantMod", WGPU_STRLEN};
            eltwise_fmac_ =
                wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);
        }

        {
            WGPUComputePipelineDescriptor eltwise_desc{
                .layout = eltwise4_scalar_pipeline_layout,
                .compute{
                    .module = ntt_shader_,
                    .entryPoint = {"EltwiseQuadraticTest", WGPU_STRLEN}
                }};

            eltwise_quadtest_ = wgpuDeviceCreateComputePipeline(device_, &eltwise_desc);
        }

        wgpuPipelineLayoutRelease(eltwise2_pipeline_layout);
        wgpuPipelineLayoutRelease(eltwise2_scalar_pipeline_layout);
        wgpuPipelineLayoutRelease(eltwise3_pipeline_layout);
        wgpuPipelineLayoutRelease(eltwise4_scalar_pipeline_layout);
    }

    scalar_buf_     = make_uniform_buffer(sizeof(device_bignum_type));
    scalar_binding_ = bind_scalar(scalar_buf_);
}

void webgpu_context::powmod_init(size_t num_exponent_bits) {
    powmod_ctx_ = std::make_unique<webgpu::powmod_context<device_bignum_type>>(
        this, num_exponent_bits);
    powmod_ctx_->init_layout();
    powmod_ctx_->init_pipeline(ntt_shader_);
    // powmod_ctx_->init_precompute();
}

webgpu::buffer_view
webgpu_context::powmod_make_precompute(const mpz_class& base,
                                       const mpz_class& p) {
    return powmod_ctx_->make_precompute_buffer(base, p);
}

webgpu::buffer_binding webgpu_context::bind_ntt(buffer_type code) {
    return ntt_n_ctx_->bind_buffer(code);
    // const size_t bind_size = encoding_size() * device_bignum_type::num_bytes;

    // if (code.size() != bind_size) {
    //     LIGERO_LOG_WARNING << std::format(
    //         "NTT binding has wrong size: {}, expect: {}",
    //         code.size(),
    //         bind_size);
    // }

    // WGPUBindGroupEntry entries = {
    //     .binding = 0,
    //     .buffer  = code.get(),
    //     .offset  = code.offset(),
    //     .size    = bind_size,
    // };

    // WGPUBindGroupDescriptor desc{
    //     .layout     = ntt_layout_,
    //     .entryCount = 1,
    //     .entries    = &entries,
    // };

    // WGPUBindGroup ntt = wgpuDeviceCreateBindGroup(device_, &desc);

    // webgpu::buffer_binding ntt_bind{ntt};
    // ntt_bind.buffers() = {buffer_type(code.get(), code.offset(), bind_size)};

    // return ntt_bind;
}

webgpu::buffer_binding
webgpu_context::bind_powmod_precompute(buffer_type precomp) {
    return powmod_ctx_->bind_precompute(precomp);
}

webgpu::buffer_binding webgpu_context::bind_powmod(buffer_type exp, buffer_type out) {
    return powmod_ctx_->bind_buffer(exp, out);
}

webgpu::buffer_binding webgpu_context::bind_powmod(buffer_type exp,
                                                   buffer_type coeff,
                                                   buffer_type out) {
    return powmod_ctx_->bind_buffer(exp, coeff, out);
}

webgpu::buffer_binding webgpu_context::bind_scalar(buffer_type s) {
    WGPUBindGroupEntry scalar_entries{.binding = 2,
                                      .buffer  = s.get(),
                                      .offset  = s.offset(),
                                      .size    = s.size()};

    WGPUBindGroupDescriptor config_desc{
        .layout     = scalar_layout_,
        .entryCount = 1,
        .entries    = &scalar_entries,
    };

    auto bg = wgpuDeviceCreateBindGroup(device_, &config_desc);
    webgpu::buffer_binding binding{bg};
    binding.buffers() = {s};
    return binding;
}

webgpu::buffer_binding webgpu_context::bind_eltwise2(buffer_type x,
                                                     buffer_type out) {
    if (x.size() != out.size()) {
        LIGERO_LOG_WARNING << std::format(
            "Unaligned eltwise binding size: {}, {}", x.size(), out.size());
    }

    WGPUBindGroupEntry entries[2] = {
        {.binding = 1,
         .buffer  = x.get(),
         .offset  = x.offset(),
         .size    = x.size()},
        {.binding = 4,
         .buffer  = out.get(),
         .offset  = out.offset(),
         .size    = out.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout     = eltwise_layout2_,
        .entryCount = 2,
        .entries    = entries,
    };

    WGPUBindGroup bindgroup = wgpuDeviceCreateBindGroup(device_, &desc);
    webgpu::buffer_binding binding{bindgroup};
    binding.buffers() = {x, out};
    return binding;
}

webgpu::buffer_binding
webgpu_context::bind_eltwise3(buffer_type x, buffer_type y, buffer_type out) {
    if (x.size() != y.size() || x.size() != out.size()) {
        LIGERO_LOG_WARNING << std::format(
            "Unaligned eltwise binding size: {}, {}, {}",
            x.size(),
            y.size(),
            out.size());
    }

    WGPUBindGroupEntry entries[3] = {
        {.binding = 1,
         .buffer  = x.get(),
         .offset  = x.offset(),
         .size    = x.size()},
        {.binding = 2,
         .buffer  = y.get(),
         .offset  = y.offset(),
         .size    = y.size()},
        {.binding = 4,
         .buffer  = out.get(),
         .offset  = out.offset(),
         .size    = out.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout     = eltwise_layout3_,
        .entryCount = 3,
        .entries    = entries,
    };

    WGPUBindGroup bindgroup = wgpuDeviceCreateBindGroup(device_, &desc);
    webgpu::buffer_binding binding{bindgroup};
    binding.buffers() = {x, y, out};
    return binding;
}

webgpu::buffer_binding webgpu_context::bind_eltwise4(buffer_type x, buffer_type y, buffer_type z,
                                                     buffer_type out) {
    if (x.size() != y.size() || x.size() != z.size() || x.size() != out.size()) {
        LIGERO_LOG_WARNING << std::format("Unaligned eltwise binding size: {}, {}, {}, {}",
                                          x.size(), y.size(), z.size(), out.size());
    }

    WGPUBindGroupEntry entries[4] = {
        {.binding = 1, .buffer = x.get(), .offset = x.offset(), .size = x.size()},
        {.binding = 2, .buffer = y.get(), .offset = y.offset(), .size = y.size()},
        {.binding = 3, .buffer = z.get(), .offset = z.offset(), .size = z.size()},
        {.binding = 4, .buffer = out.get(), .offset = out.offset(), .size = out.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout = eltwise_layout4_,
        .entryCount = 4,
        .entries = entries,
    };

    WGPUBindGroup bindgroup = wgpuDeviceCreateBindGroup(device_, &desc);
    webgpu::buffer_binding binding{bindgroup};
    binding.buffers() = {x, y, z, out};
    return binding;
}

webgpu::buffer_binding webgpu_context::bind_sha256_context(buffer_type ctx,
                                                           buffer_type digest) {
    WGPUBindGroupEntry entries[]{{.binding = 0,
                                  .buffer  = ctx.get(),
                                  .offset  = ctx.offset(),
                                  .size    = ctx.size()},
                                 {.binding = 1,
                                  .buffer  = digest.get(),
                                  .offset  = digest.offset(),
                                  .size    = digest.size()}};

    WGPUBindGroupDescriptor bind_desc{
        .layout     = sha256_context_layout_,
        .entryCount = sizeof(entries) / sizeof(WGPUBindGroupEntry),
        .entries    = entries,
    };

    WGPUBindGroup bindgroup = wgpuDeviceCreateBindGroup(device_, &bind_desc);
    webgpu::buffer_binding binding{bindgroup};
    binding.buffers() = {ctx, digest};
    return binding;
}

webgpu::buffer_binding webgpu_context::bind_sha256_buffer(buffer_type input) {
    WGPUBindGroupEntry entries[]{
        {.binding = 0,
         .buffer  = input.get(),
         .offset  = input.offset(),
         .size    = input.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout     = sha256_buffer_layout_,
        .entryCount = sizeof(entries) / sizeof(WGPUBindGroupEntry),
        .entries    = entries,
    };

    WGPUBindGroup bindgroup = wgpuDeviceCreateBindGroup(device_, &desc);
    webgpu::buffer_binding binding{bindgroup};
    binding.buffers() = {input};
    return binding;
}

webgpu::buffer_binding webgpu_context::bind_sampling(buffer_type from,
                                                     buffer_type to) {
    WGPUBindGroupEntry entries[2] = {
        {
            .binding = 1,
            .buffer  = from.get(),
            .offset  = from.offset(),
            .size    = from.size(),
        },
        {
            .binding = 4,
            .buffer  = to.get(),
            .offset  = to.offset(),
            .size    = num_samplings_ * device_bignum_type::num_bytes,
        },
    };

    WGPUBindGroupDescriptor desc{
        .layout     = sampling_layout_,
        .entryCount = 2,
        .entries    = entries,
    };

    WGPUBindGroup bindGroup = wgpuDeviceCreateBindGroup(device_, &desc);
    webgpu::buffer_binding binding{bindGroup};
    binding.buffers() = {from, to};
    return binding;
}

void webgpu_context::EltwiseAddMod(webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseAddMod", WGPU_STRLEN} };
    
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[3]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.y * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_addmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 3, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseAddMod(webgpu::buffer_binding bind,
                                   const mpz_class& k,
                                   webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseAddConstMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_addcmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseSubMod(webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseSubMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[3]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.y * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_submod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 3, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseSubConstMod(
    webgpu::buffer_binding bind,
    const mpz_class& k,
    webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseSubConstMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_subcmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseConstSubMod(
    webgpu::buffer_binding bind,
    const mpz_class& k,
    webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseConstSubMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_csubmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseMultMod(webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseMultMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[3]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.y * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_mulmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 3, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseMultMod(webgpu::buffer_binding bind,
                                    const mpz_class& k,
                                    webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseMultConstantMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_mulcmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseDivMod(webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseDivMod", WGPU_STRLEN} };   
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[3]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.y * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_divmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 3, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseMontMultMod(
    webgpu::buffer_binding bind,
    const mpz_class& k,
    webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseMontMultMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_montmul_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseBitDecompose(
    webgpu::buffer_binding bind,
    size_t pos,
    webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, pos, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseBitDecompose", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_bit_decompose_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwisePowMod(webgpu::buffer_binding ctx, webgpu::buffer_binding bind) {
    powmod_ctx_->powmod_kernel(ctx, bind, num_default_workgroups_);
}

void webgpu_context::EltwiseMultPowMod(webgpu::buffer_binding ctx, webgpu::buffer_binding bind) {
    powmod_ctx_->powmod_mul_kernel(ctx, bind, num_default_workgroups_);
}

void webgpu_context::EltwiseAccumulateMultPowMod(webgpu::buffer_binding ctx, webgpu::buffer_binding bind) {
    powmod_ctx_->powmod_acc_mul_kernel(ctx, bind, num_default_workgroups_);
}

// Z = Z + X * Y
void webgpu_context::EltwiseFMAMod(webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseFMAMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[3]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.y * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_fma_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 3, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseFMAMod(webgpu::buffer_binding bind,
                                   const mpz_class& k,
                                   webgpu::eltwise_offset element_offsets) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseFMAConstantMod", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_fmac_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseMultAssignMod(
    webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd{.label = {"EltwiseMultAssignMod", WGPU_STRLEN}};
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_mulassignmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseAddAssignMod(
    webgpu::buffer_binding bind, webgpu::eltwise_offset element_offsets) {
    WGPUCommandEncoderDescriptor cmd{.label = {"EltwiseAddAssignMod", WGPU_STRLEN}};
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[2]{
        element_offsets.x * device_bignum_type::num_bytes,
        element_offsets.z * device_bignum_type::num_bytes,
    };

    wgpuComputePassEncoderSetPipeline(pass, eltwise_addassignmod_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 2, offset_bytes);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::EltwiseQuadraticTest(webgpu::buffer_binding bind, const mpz_class& k) {
    write_limbs(scalar_buf_, k, 1);

    WGPUCommandEncoderDescriptor cmd { .label = {"EltwiseQuadraticTest", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes[4]{ 0, 0, 0, 0 };
    
    wgpuComputePassEncoderSetPipeline(pass, eltwise_quadtest_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 4, offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, scalar_binding_.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_default_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

// NTT
// ------------------------------------------------------------
void webgpu_context::encode_ntt_device_kernel(WGPUComputePassEncoder pass,
                                              webgpu::buffer_binding msg) {
    assert(msg.buffers()[0].size() == encoding_size() * device_bignum_type::num_bytes);

    ntt_k_ctx_->inverse_kernel(pass, msg, num_default_workgroups_);
    if(encoding_coset_) ntt_n_ctx_->coset_kernel(pass,msg,num_default_workgroups_,1);
    ntt_n_ctx_->forward_kernel(pass, msg, num_default_workgroups_);
}

void webgpu_context::decode_ntt_device_kernel(WGPUComputePassEncoder pass,
                                              webgpu::buffer_binding code) {
    assert(code.buffers()[0].size() ==
           encoding_size() * device_bignum_type::num_bytes);

    ntt_n_ctx_->inverse_kernel(pass, code, num_default_workgroups_);
    if(encoding_coset_) ntt_n_ctx_->coset_kernel(pass,code,num_default_workgroups_,1,true);
    ntt_2k_ctx_->fold_kernel(pass, code, num_default_workgroups_);
    ntt_k_ctx_->forward_kernel(pass, code, num_default_workgroups_);
}

void webgpu_context::encode_ntt_device(webgpu::buffer_binding msg) {
    WGPUCommandEncoderDescriptor cmd { .label = {"NTT Encode", WGPU_STRLEN} };
    WGPUCommandEncoder encoder  = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    encode_ntt_device_kernel(pass, std::move(msg));

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::encode_ntt_batch_device_kernel(
    WGPUComputePassEncoder pass, webgpu::buffer_binding rows, size_t row_count) {
    const size_t row_bytes = size_t(encoding_size()) * device_bignum_type::num_bytes;
    // WebGPU guarantees at least 65,535 workgroups in each dimension. Bound
    // the row count before multiplication and never silently include unused
    // capacity in a tail batch: the shader infers its stride from this view.
    if (!row_count || row_count > 65535 || !row_bytes ||
        rows.buffers().size() != 1 ||
        rows.buffers()[0].size() / row_bytes != row_count ||
        rows.buffers()[0].size() % row_bytes)
        throw std::invalid_argument("NTT batch must contain exactly the requested codeword rows");
    ntt_k_ctx_->inverse_kernel(pass, rows, num_default_workgroups_, row_count);
    if(encoding_coset_) ntt_n_ctx_->coset_kernel(pass,rows,num_default_workgroups_,row_count);
    ntt_n_ctx_->forward_kernel(pass, rows, num_default_workgroups_, row_count);
}

void webgpu_context::encode_ntt_batch_device(webgpu::buffer_binding rows,
                                            size_t row_count) {
    // Validate before allocating command resources, so invalid calls do not
    // leak a command encoder or leave an open compute pass.
    const size_t row_bytes = size_t(encoding_size()) * device_bignum_type::num_bytes;
    if (!row_count || row_count > 65535 || !row_bytes ||
        rows.buffers().size() != 1 ||
        rows.buffers()[0].size() / row_bytes != row_count ||
        rows.buffers()[0].size() % row_bytes)
        throw std::invalid_argument("NTT batch must contain exactly the requested codeword rows");
    WGPUCommandEncoderDescriptor descriptor{.label = {"NTT Encode Rows", WGPU_STRLEN}};
    auto encoder = wgpuDeviceCreateCommandEncoder(device_, &descriptor);
    auto pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);
    encode_ntt_batch_device_kernel(pass, std::move(rows), row_count);
    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    auto command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::decode_ntt_device(webgpu::buffer_binding code) {
    WGPUCommandEncoderDescriptor cmd { .label = {"NTT Decode", WGPU_STRLEN} };
    WGPUCommandEncoder encoder  = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    decode_ntt_device_kernel(pass, std::move(code));

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::ntt_set_coset(const mpz_class& shift,const mpz_class& modulus) {
    if(!ntt_n_ctx_) throw std::logic_error("Initialize NTT before selecting a coset");
    ntt_n_ctx_->set_coset(shift,modulus);
    encoding_coset_=true;
}

void webgpu_context::ntt_forward_k(webgpu::buffer_binding bind) {
    ntt_k_ctx_->forward(bind, calc_blocks(size_k_ / 2, workgroup_size));
}

void webgpu_context::ntt_forward_2k(webgpu::buffer_binding bind) {
    ntt_2k_ctx_->forward(bind, calc_blocks(size_k_, workgroup_size));
}

void webgpu_context::ntt_forward_n(webgpu::buffer_binding bind) {
    ntt_n_ctx_->forward(bind, calc_blocks(size_n_ / 2, workgroup_size));
}

void webgpu_context::ntt_inverse_k(webgpu::buffer_binding bind) {
    ntt_k_ctx_->inverse(bind, calc_blocks(size_k_ / 2, workgroup_size));
}

void webgpu_context::ntt_inverse_2k(webgpu::buffer_binding bind) {
    ntt_2k_ctx_->inverse(bind, calc_blocks(size_k_, workgroup_size));
}

void webgpu_context::ntt_inverse_n(webgpu::buffer_binding bind) {
    ntt_n_ctx_->inverse(bind, calc_blocks(size_n_ / 2, workgroup_size));
}

webgpu::powmod_context<webgpu_context::device_bignum_type>*
webgpu_context::get_powmod_context() {
    if (!powmod_ctx_) {
        throw std::logic_error("Uninitialized powmod context");
    }

    return powmod_ctx_.get(); 
}

void webgpu_context::sha256_init(size_t sha_instances) {
    fs::path path           = shader_root_path_ / "sha256.wgsl";
    std::string placeholder = "#INSTANCES";

    std::ifstream ifs(path);
    std::stringstream ss;
    ss << ifs.rdbuf();
    std::string source = ss.str();

    // Dynamically replace num instances
    source.replace(source.find(placeholder),
                   placeholder.size(),
                   std::to_string(sha_instances));

    WGPUShaderSourceWGSL wgslDesc {
        .chain = WGPUChainedStruct {
            .next = nullptr,
            .sType = WGPUSType_ShaderSourceWGSL,
        },
        .code = {source.c_str(), source.length()}
    };

    WGPUShaderModuleDescriptor desc {
        .nextInChain = (WGPUChainedStruct*)&wgslDesc,
        .label = {"sha256.wgsl", WGPU_STRLEN}
    };

    sha_instances_ = sha_instances;
    sha_shader_    = wgpuDeviceCreateShaderModule(device_, &desc);

    WGPUBindGroupLayoutEntry sha256_ctx_bindings[]{
        {
            .binding    = 0,
            .visibility = WGPUShaderStage_Compute,
            .buffer{.type = WGPUBufferBindingType_Storage},
        },
        {
            .binding    = 1,
            .visibility = WGPUShaderStage_Compute,
            .buffer{.type = WGPUBufferBindingType_Storage},
        }};

    WGPUBindGroupLayoutDescriptor ctx_layout_desc {
        .label = {"SHA256::context", WGPU_STRLEN},
        .entryCount = 2,
        .entries    = sha256_ctx_bindings,
    };

    sha256_context_layout_ =
        wgpuDeviceCreateBindGroupLayout(device_, &ctx_layout_desc);

    WGPUBindGroupLayoutEntry sha256_buffer_bindings[] = {
        {
            .binding    = 0,
            .visibility = WGPUShaderStage_Compute,
            .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage},
        },
    };

    WGPUBindGroupLayoutDescriptor layoutDesc {
        .label = {"SHA256::buffer", WGPU_STRLEN},
        .entryCount = 1,
        .entries    = sha256_buffer_bindings,
    };

    sha256_buffer_layout_ =
        wgpuDeviceCreateBindGroupLayout(device_, &layoutDesc);

    // ------------------------------------------------------------

    WGPUBindGroupLayout init_layouts[1]{sha256_context_layout_};

    WGPUBindGroupLayout update_layouts[2]{
        sha256_context_layout_,
        sha256_buffer_layout_,
    };

    WGPUPipelineLayoutDescriptor pipelineDesc{
        .bindGroupLayoutCount = 1,
        .bindGroupLayouts     = init_layouts,
    };

    WGPUPipelineLayout init_pipeline_layout =
        wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

    pipelineDesc.bindGroupLayoutCount = 2;
    pipelineDesc.bindGroupLayouts     = update_layouts;
    WGPUPipelineLayout update_pipeline_layout =
        wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

    WGPUComputePipelineDescriptor compute_desc{
        .layout = init_pipeline_layout,
        .compute{.module = sha_shader_},
    };

    compute_desc.label = {"sha256 init", WGPU_STRLEN};
    compute_desc.compute.entryPoint = {"sha256_init", WGPU_STRLEN};
    sha256_init_ = wgpuDeviceCreateComputePipeline(device_, &compute_desc);

    compute_desc.label = {"sha256 final", WGPU_STRLEN};
    compute_desc.compute.entryPoint = {"sha256_final", WGPU_STRLEN};
    sha256_final_ = wgpuDeviceCreateComputePipeline(device_, &compute_desc);

    compute_desc.layout = update_pipeline_layout;

    compute_desc.label = {"sha256 update", WGPU_STRLEN};
    compute_desc.compute.entryPoint = {"sha256_update", WGPU_STRLEN};
    sha256_update_ = wgpuDeviceCreateComputePipeline(device_, &compute_desc);

    wgpuPipelineLayoutRelease(init_pipeline_layout);
    wgpuPipelineLayoutRelease(update_pipeline_layout);
}

void webgpu_context::sha256_digest_init(webgpu::buffer_binding ctx) {
    WGPUCommandEncoderDescriptor cmd { .label = {"sh256_digest_init", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    // Clear context buffer
    auto& sha256_ctx = ctx.buffers()[0];
    wgpuCommandEncoderClearBuffer(
        encoder, sha256_ctx.get(), sha256_ctx.offset(), sha256_ctx.size());
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, sha256_init_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, ctx.get(), 0, nullptr);

    wgpuComputePassEncoderDispatchWorkgroups(
        pass, calc_blocks(sha_instances_, workgroup_size), 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}


void webgpu_context::sha256_digest_update(webgpu::buffer_binding ctx, webgpu::buffer_binding buf) {
    WGPUCommandEncoderDescriptor cmd { .label = {"sha256_digest_update", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, sha256_update_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, ctx.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(pass, 1, buf.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, calc_blocks(sha_instances_, workgroup_size), 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

void webgpu_context::sha256_digest_final(webgpu::buffer_binding ctx) {
    WGPUCommandEncoderDescriptor cmd { .label = {"sha256_digest_final", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, sha256_final_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, ctx.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(
        pass, calc_blocks(sha_instances_, workgroup_size), 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

// template <typename LimbType, size_t NumLimbs>
void webgpu_context::sampling_init(const std::vector<uint32_t>& index) {
    // Transcript indices change per proof; the shader and its binding shape
    // do not. A resident prover preloads them once before accepting requests.
    if (sampling_gather_ && num_samplings_ == index.size()) {
        std::vector<webgpu::device_uint128_t> padded_index(index.size());
        for (size_t i = 0; i < index.size(); ++i) padded_index[i] = index[i];
        write_buffer(sampling_index_buf_, padded_index.data(), padded_index.size());
        return;
    }
    if (sampling_gather_) wgpuComputePipelineRelease(sampling_gather_);
    if (sampling_layout_) wgpuBindGroupLayoutRelease(sampling_layout_);
    WGPUBindGroupLayoutEntry index_binding[] = {
        {.binding    = 3,
         .visibility = WGPUShaderStage_Compute,
         .buffer{.type = WGPUBufferBindingType_Uniform}},
    };

    WGPUBindGroupLayoutDescriptor index_desc {
        .label = {"Sampling::index", WGPU_STRLEN},
        .entryCount = sizeof(index_binding) / sizeof(WGPUBindGroupLayoutEntry),
        .entries    = index_binding,
    };

    auto index_layout = wgpuDeviceCreateBindGroupLayout(device_, &index_desc);

    {
        WGPUBindGroupLayoutEntry bindings[2] = {
            {.binding    = 1,
             .visibility = WGPUShaderStage_Compute,
             .buffer     = {.type = WGPUBufferBindingType_ReadOnlyStorage}},
            {.binding    = 4,
             .visibility = WGPUShaderStage_Compute,
             .buffer =
                 {
                     .type             = WGPUBufferBindingType_Storage,
                     .hasDynamicOffset = true,
                 }},
        };

        WGPUBindGroupLayoutDescriptor desc {
            .label = {"Sampling::buffer", WGPU_STRLEN},
            .entryCount = 2,
            .entries    = bindings,
        };

        sampling_layout_ = wgpuDeviceCreateBindGroupLayout(device_, &desc);
    }

    // --------------------------------------------------
    {
        WGPUBindGroupLayout layouts[]{
            sampling_layout_,
            index_layout,
        };

        WGPUPipelineLayoutDescriptor pipelineDesc{
            .bindGroupLayoutCount = 2,
            .bindGroupLayouts     = layouts,
        };

        WGPUPipelineLayout layout =
            wgpuDeviceCreatePipelineLayout(device_, &pipelineDesc);

        WGPUComputePipelineDescriptor desc{
            .layout = layout,
            .compute{.module = ntt_shader_},
        };

        desc.compute.entryPoint = {"sample_gather", WGPU_STRLEN};
        sampling_gather_ = wgpuDeviceCreateComputePipeline(device_, &desc);

        wgpuPipelineLayoutRelease(layout);
    }

    // --------------------------------------------------
    num_samplings_           = index.size();
    num_sampling_workgroups_ = calc_blocks(index.size(), workgroup_size);

    // Pad the index to satisfy uniform 16 byte alignment requirement
    std::vector<webgpu::device_uint128_t> padded_index(index.size());
    for (size_t i = 0; i < index.size(); i++) {
        padded_index[i] = index[i];
    }

    sampling_index_buf_ = make_uniform_buffer(padded_index.size() *
                                              sizeof(webgpu::device_uint128_t));
    write_buffer(sampling_index_buf_, padded_index.data(), padded_index.size());

    // --------------------------------------------------

    WGPUBindGroupEntry entries[] = {
        {.binding = 3,
         .buffer  = sampling_index_buf_.get(),
         .offset  = sampling_index_buf_.offset(),
         .size    = sampling_index_buf_.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout     = index_layout,
        .entryCount = sizeof(entries) / sizeof(WGPUBindGroupEntry),
        .entries    = entries,
    };

    sampling_index_binding_ = wgpuDeviceCreateBindGroup(device_, &desc);
    sampling_index_binding_.buffers() = {sampling_index_buf_};
    wgpuBindGroupLayoutRelease(index_layout);
}


void webgpu_context::sample_gather(webgpu::buffer_binding bind, size_t sampling_count) {
    WGPUCommandEncoderDescriptor cmd { .label = {"sample_gather", WGPU_STRLEN} };
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_, &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    uint32_t offset_bytes =
        sampling_count * num_samplings_ * device_bignum_type::num_bytes;
    wgpuComputePassEncoderSetPipeline(pass, sampling_gather_);
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 1, &offset_bytes);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, sampling_index_binding_.get(), 0, nullptr);

    wgpuComputePassEncoderDispatchWorkgroups(
        pass, num_sampling_workgroups_, 1, 1);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    submit(command);
}

uint32_t webgpu_context::message_size() const {
    return size_l_;
}

uint32_t webgpu_context::padding_size() const {
    return size_k_;
}

uint32_t webgpu_context::encoding_size() const {
    return size_n_;
}

uint32_t webgpu_context::message_bytes() const {
    return size_l_ * sizeof(device_bignum_type);
}

uint32_t webgpu_context::padding_bytes() const {
    return size_k_ * sizeof(device_bignum_type);
}

uint32_t webgpu_context::encoding_bytes() const {
    return size_n_ * sizeof(device_bignum_type);
}

webgpu_context::buffer_type webgpu_context::make_message_buffer() {
    return make_device_buffer(message_size() *
                              device_bignum_type::num_bytes);
}

webgpu_context::buffer_type webgpu_context::make_codeword_buffer() {
    return make_device_buffer(encoding_size() *
                              device_bignum_type::num_bytes);
}

webgpu_context::buffer_type webgpu_context::make_sample_buffer() {
    return make_device_buffer(vm::params::sample_size *
                              device_bignum_type::num_bytes);
}

void webgpu_context::write_limbs(buffer_type buf, const mpz_class& val, size_t size) {
    device_bignum_type tmp(val);
    std::vector<device_bignum_type> host_buf(size, tmp);
    write_buffer(buf, host_buf.data(), host_buf.size());
}

void webgpu_context::write_limbs(buffer_type buf, const std::vector<mpz_class>& vals) {
    std::vector<device_bignum_type> host_buf(vals.size());
    for (size_t i = 0; i < vals.size(); i++) {
        host_buf[i] = vals[i];
    }
    write_buffer(buf, host_buf.data(), host_buf.size());
}

} // namespace ligero
