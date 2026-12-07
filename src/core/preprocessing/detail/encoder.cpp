#include <ligetron/core/preprocessing/detail/encoder.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>

#include <utility>

namespace ligero::core::preprocessing::detail {

encoder::builder::builder(webgpu_context& ctx) : ctx_(ctx), actions_() {}

encoder::builder& encoder::builder::encode(webgpu::buffer_view buf) {
    actions_.emplace_back(action::Encode, buf);
    return *this;
}

encoder::builder& encoder::builder::decode(webgpu::buffer_view buf) {
    actions_.emplace_back(action::Decode, buf);
    return *this;
}

encoder encoder::builder::build() {
    encoder enc;
    enc.ctx_ = &ctx_;
    for (auto [act, buf] : actions_) {
        enc.bindings_.emplace_back(act, ctx_.bind_ntt(buf));
    }
    return enc;
}

encoder::encoder() : ctx_(nullptr) {}

void encoder::run() {
    if (bindings_.empty()) {
        return;
    }

    WGPUCommandEncoderDescriptor descriptor{.label = {"NTT Batch", WGPU_STRLEN}};
    WGPUCommandEncoder command_encoder =
        wgpuDeviceCreateCommandEncoder(ctx_->device(), &descriptor);
    WGPUComputePassEncoder pass =
        wgpuCommandEncoderBeginComputePass(command_encoder, nullptr);

    for (auto [act, binding] : bindings_) {
        switch (act) {
            case action::Encode:
                ctx_->encode_ntt_device_kernel(pass, std::move(binding));
                break;
            case action::Decode:
                ctx_->decode_ntt_device_kernel(pass, std::move(binding));
                break;
        }
    }

    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);

    WGPUCommandBuffer command =
        wgpuCommandEncoderFinish(command_encoder, nullptr);
    wgpuCommandEncoderRelease(command_encoder);
    ctx_->submit(command);
}

} // namespace ligero::core::preprocessing::detail
