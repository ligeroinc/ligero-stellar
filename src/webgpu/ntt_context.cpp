#include <cmath>
#include <iostream>

#include <ligetron/util/resource_ptr.hpp>
#include <ligetron/webgpu/common.hpp>
#include <ligetron/webgpu/device_bignum.hpp>
#include <ligetron/webgpu/ntt_context.hpp>

namespace ligero {
namespace webgpu {

ntt_context_base::ntt_context_base(device_context *device, uint32_t degree)
    : device_(device), degree_(degree) {
    iterations_ = std::log2(degree);
}

void ntt_context_base::init_buffer(size_t bignum_size, size_t config_size) {
    assert(degree_ > 0);
    assert(iterations_ > 0);

    // Make sure uniform is 256 byte aligned
    assert(config_size % 256 == 0);

    // Create log2(N) copys of configurations in order to dynamically select at
    // runtimge Plus one to leave space for unused [0]
    config_ = device_->make_uniform_buffer(config_size * (iterations_ + 1));

    // Allocate storage buffers
    // --------------------------------------------------
    omegas_.resize(iterations_ + 1);
    inv_omegas_.resize(iterations_ + 1);

    for (size_t i = 1; i <= iterations_; i++) {
        // Size N FFT only needs N/2 omegas
        const size_t omega_bytes = ((1ull << i) / 2) * bignum_size;
        omegas_[i]               = device_->make_device_buffer(omega_bytes);
        inv_omegas_[i]           = device_->make_device_buffer(omega_bytes);
    }

    // NB: Since position 0 is never used, we fill shared omegas for all
    // iterations in it
    const size_t shared_omegas_bytes =
        bignum_size * ((1ull << ntt_shared_iterations) - 1);

    omegas_[0]     = device_->make_device_buffer(shared_omegas_bytes);
    inv_omegas_[0] = device_->make_device_buffer(shared_omegas_bytes);
}

void ntt_context_base::init_layout() {
    // @group(0) bindings (Storage)
    // --------------------------------------------------
    {
        WGPUBindGroupLayoutEntry ntt_binding{
            .binding    = 0,
            .visibility = WGPUShaderStage_Compute,
            .buffer{
                .type = WGPUBufferBindingType_Storage,
            },
        };

        WGPUBindGroupLayoutDescriptor ntt_desc{
            .label      = {"Bignum::ntt_buffer", WGPU_STRLEN},
            .entryCount = 1,
            .entries    = &ntt_binding,
        };

        bgl_compute_ = make_bindgroup_layout(device_->device(), &ntt_desc);
    }

    // @group(1) bindings (NTT config)
    // --------------------------------------------------
    {
        WGPUBindGroupLayoutEntry ntt_config_bindings[2] = {
            {.binding    = 0,
             .visibility = WGPUShaderStage_Compute,
             .buffer     = {.type = WGPUBufferBindingType_Uniform}},
            {
                .binding    = 1,
                .visibility = WGPUShaderStage_Compute,
                .buffer     = {.type = WGPUBufferBindingType_ReadOnlyStorage},
            },
        };

        WGPUBindGroupLayoutDescriptor ntt_config_desc{
            .label      = {"Bignum::ntt_config", WGPU_STRLEN},
            .entryCount = 2,
            .entries    = ntt_config_bindings,
        };

        bgl_config_ =
            make_bindgroup_layout(device_->device(), &ntt_config_desc);
    }
}

void ntt_context_base::init_pipeline(WGPUShaderModule shader) {
    WGPUBindGroupLayout ntt_binds[2] = {
        bgl_compute_.get(),
        bgl_config_.get(),
    };

    WGPUPipelineLayoutDescriptor pipelineDesc{
        .bindGroupLayoutCount = 2,
        .bindGroupLayouts     = ntt_binds,
    };

    WGPUPipelineLayout ntt_pipeline_layout =
        wgpuDeviceCreatePipelineLayout(device_->device(), &pipelineDesc);

    {
        WGPUComputePipelineDescriptor ntt_desc{
            .layout = ntt_pipeline_layout,
            .compute{
                .module = shader,
            },
        };

        ntt_desc.compute.entryPoint = {"ntt_forward_radix2", WGPU_STRLEN};
        ppl_forward_ = make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_forward_radix2_shared", WGPU_STRLEN};
        ppl_forward_shared_ =
            make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_inverse_radix2", WGPU_STRLEN};
        ppl_inverse_ = make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_inverse_radix2_shared", WGPU_STRLEN};
        ppl_inverse_shared_ =
            make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_bit_reverse", WGPU_STRLEN};
        ppl_bit_reverse_ = make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_reduce4p", WGPU_STRLEN};
        ppl_reduce_ = make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_adjust_inverse_reduce", WGPU_STRLEN};
        ppl_adjust_inverse_ =
            make_compute_pipeline(device_->device(), &ntt_desc);

        ntt_desc.compute.entryPoint = {"ntt_fold", WGPU_STRLEN};
        ppl_fold_ = make_compute_pipeline(device_->device(), &ntt_desc);
        ntt_desc.compute.entryPoint = {"ntt_coset_scale", WGPU_STRLEN};
        ppl_coset_ = make_compute_pipeline(device_->device(), &ntt_desc);
    }

    wgpuPipelineLayoutRelease(ntt_pipeline_layout);
}

template <typename Bignum>
ntt_context<Bignum>::ntt_context(device_context *device,
                                 WGPUShaderModule shader,
                                 size_t degree,
                                 const mpz_class& nth_root,
                                 const mpz_class& p)
    : ntt_context_base(device, degree) {
    init(shader, nth_root, p);
}

template <typename Bignum>
void ntt_context<Bignum>::init(WGPUShaderModule shader,
                               const mpz_class& nth_root,
                               const mpz_class& p) {
    init_buffer(sizeof(device_bignum_type),
                sizeof(ntt_config<device_bignum_type>));
    init_layout();
    init_pipeline(shader);
    init_config(nth_root, p);
    init_binding();
}

template <typename Bignum>
void ntt_context<Bignum>::init_config(const mpz_class& nth_root,
                                      const mpz_class& p) {
    precompute_omegas(omegas_, nth_root, p);

    mpz_class inv_root;
    mpz_invert(inv_root.get_mpz_t(), nth_root.get_mpz_t(), p.get_mpz_t());

    precompute_omegas(inv_omegas_, inv_root, p);

    // Precompute N^-1
    mpz_class degree_inv = degree_;
    mpz_invert(degree_inv.get_mpz_t(), degree_inv.get_mpz_t(), p.get_mpz_t());

    // Precompute Montgomery form w' = w * beta mod p
    degree_inv = (degree_inv << device_bignum_type::num_bits) % p;

    ntt_config<device_bignum_type> config{
        .N_inv = device_bignum_type(degree_inv),
        .N     = degree_,
        .log2N = iterations_,
        .M     = 1,
    };

    // We actually need iterations [1, log2(N)], add 0 to save index calculation
    std::vector<ntt_config<device_bignum_type>> configs;
    for (size_t i = 0; i <= iterations_; i++) {
        config.M    = 1u << i;
        config.iter = i;
        configs.push_back(config);
    }

    // Write to device buffer
    device_->write_buffer(config_, configs.data(), configs.size());
}

template <typename Bignum>
void ntt_context<Bignum>::init_binding() {
    forward_bindings_.resize(iterations_ + 1, nullptr);
    inverse_bindings_.resize(iterations_ + 1, nullptr);

    for (size_t i = 0; i <= iterations_; i++) {
        WGPUBindGroupEntry config_entries[2] = {
            {
                .binding = 0,
                .buffer  = config_.get(),
                .offset  = i * sizeof(ntt_config<device_bignum_type>),
                .size    = sizeof(ntt_config<device_bignum_type>),
            },
            {
                .binding = 1,
                .buffer  = omegas_[i].get(),
                .offset  = omegas_[i].offset(),
                .size    = omegas_[i].size(),
            },
        };

        WGPUBindGroupDescriptor config_desc{
            .layout     = bgl_config_.get(),
            .entryCount = sizeof(config_entries) / sizeof(WGPUBindGroupEntry),
            .entries    = config_entries,
        };

        forward_bindings_[i] =
            wgpuDeviceCreateBindGroup(device_->device(), &config_desc);

        config_entries[1].binding = 1;
        config_entries[1].buffer  = inv_omegas_[i].get();
        config_entries[1].offset  = inv_omegas_[i].offset();
        config_entries[1].size    = inv_omegas_[i].size();

        inverse_bindings_[i] =
            wgpuDeviceCreateBindGroup(device_->device(), &config_desc);
    }
}

template <typename Bignum>
void ntt_context<Bignum>::precompute_omegas(std::span<buffer_view> out,
                                            const mpz_class& nth_root,
                                            const mpz_class& p) {
    assert(out.size() == iterations_ + 1);

    std::vector<device_bignum_type> omegas(degree_ / 2);
    for (size_t i = 0; i < degree_ / 2; i++) {
        mpz_class omega;
        mpz_powm_ui(omega.get_mpz_t(), nth_root.get_mpz_t(), i, p.get_mpz_t());

        // Precompute Montgomery form w' = w * beta mod p
        omega <<= device_bignum_type::num_bits;
        mpz_mod(omega.get_mpz_t(), omega.get_mpz_t(), p.get_mpz_t());

        omegas[i] = omega;
    }

    for (size_t i = 1; i <= iterations_; i++) {
        const size_t M          = 1ull << i;
        const size_t num_omegas = M / 2;
        const size_t stride     = degree_ / M;
        std::vector<device_bignum_type> curr_omegas(num_omegas);

        for (size_t j = 0; j < num_omegas; j++) {
            curr_omegas[j] = omegas[j * stride];
        }

        device_->write_buffer(out[i], curr_omegas.data(), curr_omegas.size());
    }

    // Set shared omegas at position 0
    std::vector<device_bignum_type> shared_omegas(
        (1ull << ntt_shared_iterations) - 1);
    for (size_t i = 1, base = 0; i <= ntt_shared_iterations; i++) {
        const size_t M          = 1ull << i;
        const size_t num_omegas = M / 2;
        const size_t stride     = degree_ / M;

        for (size_t j = 0; j < num_omegas; j++) {
            shared_omegas[base + j] = omegas[j * stride];
        }
        base += num_omegas;
    }
    device_->write_buffer(out[0], shared_omegas.data(), shared_omegas.size());
}

template <typename Bignum>
buffer_binding ntt_context<Bignum>::bind_buffer(buffer_view buf) {
    const size_t bind_size = buf.size() * device_bignum_type::num_bytes;

    WGPUBindGroupEntry entries{
        .binding = 0,
        .buffer  = buf.get(),
        .offset  = buf.offset(),
        .size    = buf.size(),
    };

    WGPUBindGroupDescriptor desc{
        .layout     = bgl_compute_.get(),
        .entryCount = 1,
        .entries    = &entries,
    };

    WGPUBindGroup bg = wgpuDeviceCreateBindGroup(device_->device(), &desc);

    webgpu::buffer_binding binding(bg);
    binding.buffers().push_back(buf);

    return binding;
}

template <typename Bignum>
void ntt_context<Bignum>::set_coset(const mpz_class& shift,const mpz_class& p) {
    if(shift<=0 || shift>=p) throw std::invalid_argument("Noncanonical encoding coset");
    mpz_class order, inverse;
    mpz_powm_ui(order.get_mpz_t(),shift.get_mpz_t(),degree_,p.get_mpz_t());
    if(order==1) throw std::invalid_argument("Encoding coset intersects message domain");
    mpz_invert(inverse.get_mpz_t(),shift.get_mpz_t(),p.get_mpz_t());
    for(size_t direction=0;direction<2;++direction) {
        const auto& factor=direction ? inverse : shift;
        mpz_class power=1;
        std::vector<Bignum> values(degree_);
        for(size_t i=0;i<degree_;++i) {
            values[i]=Bignum((power<<Bignum::num_bits)%p);
            power=(power*factor)%p;
        }
        coset_factors_[direction]=device_->make_device_buffer(values.size()*sizeof(Bignum));
        device_->write_buffer(coset_factors_[direction],values.data(),values.size());
        WGPUBindGroupEntry entries[2]={
            {.binding=0,.buffer=config_.get(),.offset=config_.offset(),.size=sizeof(ntt_config<Bignum>)},
            {.binding=1,.buffer=coset_factors_[direction].get(),.offset=coset_factors_[direction].offset(),.size=coset_factors_[direction].size()}};
        WGPUBindGroupDescriptor descriptor{.layout=bgl_config_.get(),.entryCount=2,.entries=entries};
        coset_bindings_[direction]=buffer_binding(wgpuDeviceCreateBindGroup(device_->device(),&descriptor));
    }
}

template <typename Bignum>
void ntt_context<Bignum>::coset_kernel(WGPUComputePassEncoder pass,buffer_binding bind,
                                     size_t workgroups,size_t rows,bool inverse) {
    if(!coset_bindings_[inverse].get()) throw std::logic_error("Uninitialized encoding coset");
    wgpuComputePassEncoderSetPipeline(pass,ppl_coset_.get());
    wgpuComputePassEncoderSetBindGroup(pass,0,bind.get(),0,nullptr);
    wgpuComputePassEncoderSetBindGroup(pass,1,coset_bindings_[inverse].get(),0,nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass,workgroups,rows,1);
}

template <typename Bignum>
void ntt_context<Bignum>::forward_kernel(WGPUComputePassEncoder pass,
                                         buffer_binding bind,
                                         size_t num_workgroups,
                                         size_t row_count) {
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, ppl_forward_.get());
    // for (int iter = 1; iter > 0; iter--) {
    for (uint32_t iter = iterations_; iter > ntt_shared_iterations; iter--) {
        wgpuComputePassEncoderSetBindGroup(
            pass, 1, forward_bindings_[iter].get(), 0, nullptr);
        wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, row_count, 1);
    }

    const uint32_t num_shared_workgroups = degree_ / ntt_shared_size;
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, forward_bindings_[0].get(), 0, nullptr);
    wgpuComputePassEncoderSetPipeline(pass, ppl_forward_shared_.get());
    // NB: shared kernel need exact number of workgroups
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_shared_workgroups, row_count, 1);

    /// DIF butterfly performs bit reversal at the end
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, forward_bindings_[0].get(), 0, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, ppl_bit_reverse_.get());
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, row_count, 1);
}

template <typename Bignum>
void ntt_context<Bignum>::inverse_kernel(WGPUComputePassEncoder pass,
                                         buffer_binding bind,
                                         size_t num_workgroups,
                                         size_t row_count) {
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, inverse_bindings_[0].get(), 0, nullptr);

    /// DIT butterfly performs bit reversal at the beginning
    wgpuComputePassEncoderSetPipeline(pass, ppl_bit_reverse_.get());
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, row_count, 1);

    const uint32_t num_shared_workgroups = degree_ / ntt_shared_size;
    wgpuComputePassEncoderSetPipeline(pass, ppl_inverse_shared_.get());
    // NB: shared kernel need exact number of workgroups
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_shared_workgroups, row_count, 1);

    wgpuComputePassEncoderSetPipeline(pass, ppl_inverse_.get());
    for (uint32_t iter = ntt_shared_iterations + 1; iter <= iterations_;
         iter++) {
        wgpuComputePassEncoderSetBindGroup(
            pass, 1, inverse_bindings_[iter].get(), 0, nullptr);
        wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, row_count, 1);
    }

    wgpuComputePassEncoderSetPipeline(pass, ppl_adjust_inverse_.get());
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, row_count, 1);
}

template <typename Bignum>
void ntt_context<Bignum>::fold_kernel(WGPUComputePassEncoder pass,
                                      buffer_binding bind,
                                      size_t num_workgroups) {
    wgpuComputePassEncoderSetBindGroup(pass, 0, bind.get(), 0, nullptr);
    wgpuComputePassEncoderSetBindGroup(
        pass, 1, forward_bindings_[0].get(), 0, nullptr);

    wgpuComputePassEncoderSetPipeline(pass, ppl_fold_.get());
    wgpuComputePassEncoderDispatchWorkgroups(pass, num_workgroups, 1, 1);
}

template <typename Bignum>
void ntt_context<Bignum>::forward(buffer_binding bind, size_t num_workgroups) {
    const std::string label = std::format("NTT Forward (N={})", degree_);
    WGPUCommandEncoderDescriptor cmd{.label = {label.c_str(), WGPU_STRLEN}};
    WGPUCommandEncoder encoder =
        wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    forward_kernel(pass, bind, num_workgroups);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    device_->submit(command);
}

template <typename Bignum>
void ntt_context<Bignum>::inverse(buffer_binding bind, size_t num_workgroups) {
    const std::string label = std::format("NTT Inverse (N={})", degree_);
    WGPUCommandEncoderDescriptor cmd{.label = {label.c_str(), WGPU_STRLEN}};
    WGPUCommandEncoder encoder =
        wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    inverse_kernel(pass, bind, num_workgroups);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    device_->submit(command);
}

template <typename Bignum>
void ntt_context<Bignum>::fold(buffer_binding bind, size_t num_workgroups) {
    const std::string label = std::format("Fold (N={})", degree_);
    WGPUCommandEncoderDescriptor cmd{.label = {label.c_str(), WGPU_STRLEN}};
    WGPUCommandEncoder encoder =
        wgpuDeviceCreateCommandEncoder(device_->device(), &cmd);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(encoder, nullptr);

    fold_kernel(pass, bind, num_workgroups);

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    device_->submit(command);
}

template struct ntt_context<device_uint256_t>;

} // namespace webgpu
} // namespace ligero
