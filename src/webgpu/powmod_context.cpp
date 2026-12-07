#include <ligetron/webgpu/common.hpp>
#include <ligetron/webgpu/powmod_context.hpp>
#include <util/log.hpp>

namespace ligero::webgpu {

powmod_context_base::powmod_context_base(device_context* device, size_t num_exponent_bits)
    : device_(device), num_exponent_bits_(num_exponent_bits) {}

buffer_binding powmod_context_base::bind_precompute(buffer_view buf) {
    WGPUBindGroupEntry entries[] = {
        {.binding = 4, .buffer = buf.get(), .offset = buf.offset(), .size = buf.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout     = layout_powmod_precompute_.get(),
        .entryCount = sizeof(entries) / sizeof(WGPUBindGroupEntry),
        .entries    = entries,
    };

    buffer_binding bind = wgpuDeviceCreateBindGroup(device_->device(), &desc);
    bind.buffers() = {buf};
    return bind;
}

buffer_binding powmod_context_base::bind_buffer(buffer_view exp, buffer_view out) {
    WGPUBindGroupEntry entries[2] = {
        {.binding = 5, .buffer = exp.get(), .offset = exp.offset(), .size = exp.size()},
        {.binding = 7, .buffer = out.get(), .offset = out.offset(), .size = out.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout = layout_powm2_.get(),
        .entryCount = 2,
        .entries = entries,
    };

    buffer_binding binding = wgpuDeviceCreateBindGroup(device_->device(), &desc);
    binding.buffers() = {exp, out};
    return binding;
}

buffer_binding powmod_context_base::bind_buffer(buffer_view exp, buffer_view coeff,
                                                buffer_view out) {
    if (coeff.size() != out.size()) {
        LIGERO_LOG_WARNING << std::format("Unaligned powmod binding size: {}, {}", coeff.size(),
                                          out.size());
    }

    WGPUBindGroupEntry entries[3] = {
        {.binding = 5, .buffer = exp.get(), .offset = exp.offset(), .size = exp.size()},
        {.binding = 6, .buffer = coeff.get(), .offset = coeff.offset(), .size = coeff.size()},
        {.binding = 7, .buffer = out.get(), .offset = out.offset(), .size = out.size()},
    };

    WGPUBindGroupDescriptor desc{
        .layout = layout_powm3_.get(),
        .entryCount = 3,
        .entries = entries,
    };

    buffer_binding binding = wgpuDeviceCreateBindGroup(device_->device(), &desc);
    binding.buffers() = {exp, coeff, out};
    return binding;
}

void powmod_context_base::init_layout() {
    // Initialize layout
    // --------------------------------------------------
    {
        WGPUBindGroupLayoutEntry bindings[2] = {
            {
                .binding      = 5,
                .visibility   = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage, .hasDynamicOffset = false},
            },
            {
                .binding      = 7,
                .visibility   = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_Storage, .hasDynamicOffset = false},
            }};

        WGPUBindGroupLayoutDescriptor powmod_desc{
            .label = {"Bignum::powmod2_buffer", WGPU_STRLEN},
            .entryCount = 2,
            .entries = bindings,
        };

        layout_powm2_ = make_bindgroup_layout(device_->device(), &powmod_desc);
    }

    
    {
        WGPUBindGroupLayoutEntry powmod_bindings[3] = {
            {
                .binding      = 5,
                .visibility   = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage, .hasDynamicOffset = false},
            },
            {
                .binding      = 6,
                .visibility   = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_ReadOnlyStorage, .hasDynamicOffset = false},
            },
            {
                .binding      = 7,
                .visibility   = WGPUShaderStage_Compute,
                .buffer{.type = WGPUBufferBindingType_Storage, .hasDynamicOffset = false},
            }};

        WGPUBindGroupLayoutDescriptor powmod_desc{
            .label = {"Bignum::powmod3_buffer", WGPU_STRLEN},
            .entryCount = 3,
            .entries = powmod_bindings,
        };

        layout_powm3_ = make_bindgroup_layout(device_->device(), &powmod_desc);
    }

    {
        WGPUBindGroupLayoutEntry powmod_precomp_bindings[1] = {
            {
                .binding    = 4,
                .visibility = WGPUShaderStage_Compute,
                .buffer{
                    .type   = WGPUBufferBindingType_Uniform,
                },
            },
        };

        WGPUBindGroupLayoutDescriptor powmod_precomp_desc{
            .label      = {"Bignum::powmod_precompute_layout", WGPU_STRLEN},
            .entryCount = 1,
            .entries    = powmod_precomp_bindings,
        };

        layout_powmod_precompute_ =
            make_bindgroup_layout(device_->device(), &powmod_precomp_desc);
    }
}

void powmod_context_base::init_pipeline(WGPUShaderModule shader) {
    // Initialize pipeline
    // --------------------------------------------------
    WGPUBindGroupLayout bgl_powm2[2] = {
        layout_powm2_.get(),
        layout_powmod_precompute_.get(),
    };

    WGPUBindGroupLayout bgl_powm3[2] = {
        layout_powm3_.get(),
        layout_powmod_precompute_.get(),
    };

    WGPUPipelineLayoutDescriptor pipelineDesc{
        .bindGroupLayoutCount = 2,
        .bindGroupLayouts = bgl_powm2,
    };

    WGPUPipelineLayout ppl_powm2 =
        wgpuDeviceCreatePipelineLayout(device_->device(), &pipelineDesc);

    pipelineDesc.bindGroupLayouts = bgl_powm3;
    WGPUPipelineLayout ppl_powm3 =
        wgpuDeviceCreatePipelineLayout(device_->device(), &pipelineDesc);

    {
        WGPUComputePipelineDescriptor desc{
            .layout = ppl_powm2,
            .compute{
                .module = shader,
                .entryPoint = {"EltwisePowMod", WGPU_STRLEN},
            }};
        pipeline_powm_          = make_compute_pipeline(device_->device(), &desc);

        desc.layout = ppl_powm3;
        desc.compute.entryPoint = {"EltwiseMultPowMod", WGPU_STRLEN};
        pipeline_powm_mul_      = make_compute_pipeline(device_->device(), &desc);
        desc.compute.entryPoint = {"EltwiseAccumulateMultPowMod", WGPU_STRLEN};
        pipeline_powm_acc_mul_  = make_compute_pipeline(device_->device(), &desc);
    }

    wgpuPipelineLayoutRelease(ppl_powm2);
    wgpuPipelineLayoutRelease(ppl_powm3);
}

void powmod_context_base::powmod_kernel(buffer_binding precomp, buffer_binding bind,
                                        size_t threads) {
    WGPUCommandEncoderDescriptor cmd{.label = {"EltwisePowMod", WGPU_STRLEN}};
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, pipeline_powm_.get());
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(pass, 1, precomp.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass, threads, 1, 1);
    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    device_->submit(command);
}

void powmod_context_base::powmod_mul_kernel(buffer_binding precomp, buffer_binding bind,
                                            size_t threads) {
    WGPUCommandEncoderDescriptor cmd{.label = {"EltwiseMultPowMod", WGPU_STRLEN}};
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, pipeline_powm_mul_.get());
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(pass, 1, precomp.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass, threads, 1, 1);
    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    device_->submit(command);
}

void powmod_context_base::powmod_acc_mul_kernel(buffer_binding precomp, buffer_binding bind,
                                                size_t threads) {
    WGPUCommandEncoderDescriptor cmd{.label = {"EltwiseAccumulateMultPowMod", WGPU_STRLEN}};
    WGPUCommandEncoder encoder = wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, pipeline_powm_acc_mul_.get());
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(pass, 1, precomp.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass, threads, 1, 1);
    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    device_->submit(command);
}

template <typename Bignum>
powmod_context<Bignum>::powmod_context(device_context* engine, size_t num_exponent_bits)
    : powmod_context_base(engine, num_exponent_bits) {}

template <typename Bignum>
buffer_view powmod_context<Bignum>::make_precompute_buffer(const mpz_class& base,
                                                           const mpz_class& p) {
    const size_t buffer_size = num_exponent_bits_ * Bignum::num_bytes;

    auto buf = device_->make_uniform_buffer(buffer_size);

    // Set precomp[i] = r^(2^i)R mod p (Montgomery form)
    // The shader code will start with 1 (**NOT** in Montgomery form)
    // such that after Montgomery reduction we don't need convert the result
    // back
    std::vector<Bignum> precomp(num_exponent_bits_);
    assert(base < p);
    mpz_class rpow = base;
    for (int i = 0; i < precomp.size(); i++) {
        // r' = r * beta mod p
        precomp[i] = (rpow << Bignum::num_bits) % p;
        rpow = (rpow * rpow) % p;
    }

    device_->write_buffer(buf, precomp.data(), precomp.size());
    return buf;
}

template struct powmod_context<device_uint256_t>;

} // namespace ligero::webgpu

