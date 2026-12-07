#include <ligetron/core/preprocessing/detail/lookup.hpp>

namespace ligero::core::preprocessing::detail {

// void lookup_impl::init(webgpu_context& ctx, webgpu::buffer_view X, webgpu::buffer_view A,
//                     webgpu::buffer_view rB, webgpu::buffer_view C, webgpu::buffer_view bn_exp,
//                     webgpu::buffer_view bn_cnti, webgpu::buffer_view out0, webgpu::buffer_view out1)
// {
//     ctx_ = &ctx;

//     buf_A_  = ctx_->make_message_buffer();
//     buf_C_  = ctx_->make_message_buffer();
//     buf_t0_ = ctx_->make_message_buffer();
//     buf_t1_ = ctx_->make_message_buffer();

//     bind_A_          = ctx_->bind_eltwise3(bn_exp, A, buf_A_);
//     bind_C_          = ctx_->bind_eltwise3(bn_cnti, C, buf_C_);
//     bind_XA_t0_      = ctx_->bind_eltwise3(X, buf_A_, buf_t0_);
//     bind_t0B_t1_     = ctx_->bind_eltwise3(buf_t0_, rB, buf_t1_);
//     bind_t1C_out0_   = ctx_->bind_eltwise3(buf_t1_, buf_C_, out0);
//     bind_out0C_out1_ = ctx_->bind_eltwise3(out0, C, out1);
// }

// void lookup_r::run() {
//     ctx_->EltwiseMultMod(bind_A_);
//     ctx_->EltwiseMultMod(bind_C_);

//     ctx_->EltwiseSubMod(bind_XA_t0_);
//     ctx_->EltwiseSubMod(bind_t0B_t1_);
//     ctx_->EltwiseSubMod(bind_t1C_out0_);
//     ctx_->EltwiseSubMod(bind_out0C_out1_);
// }

} // namespace ligero::core::preprocessing::detail
