#include <ligetron/core/preprocessing/detail/sha256_hasher.hpp>

namespace ligero::core::preprocessing::detail {

sha256_hasher::builder::builder(webgpu_context& ctx) : ctx_(ctx) {}

sha256_hasher::builder& sha256_hasher::builder::hash(webgpu::buffer_view buf) {
    actions_.push_back(buf);
    return *this;
}

sha256_hasher sha256_hasher::builder::build(webgpu::buffer_view out) {
    sha256_hasher hasher;
    hasher.ctx_     = &ctx_;
    hasher.ctx_buf_ = ctx_.make_device_buffer(ctx_.encoding_size() *
                                              sizeof(typename webgpu_context::sha256_context));
    hasher.ctx_binding_ = ctx_.bind_sha256_context(hasher.ctx_buf_, out);
    for (const auto& buf : actions_) {
        hasher.bindings_.push_back(ctx_.bind_sha256_buffer(buf));
    }
    ctx_.sha256_digest_init(hasher.ctx_binding_);
    return hasher;
}

sha256_hasher::sha256_hasher() : ctx_(nullptr) {}

sha256_hasher& sha256_hasher::run() {
    assert(ctx_);
    assert(ctx_buf_.get() && ctx_binding_.get());

    for (const auto& bind : bindings_) {
        ctx_->sha256_digest_update(ctx_binding_, bind);
    }
    return *this;
}

void sha256_hasher::shutdown() {
    assert(ctx_);
    assert(ctx_buf_.get() && ctx_binding_.get());
    ctx_->sha256_digest_final(ctx_binding_);
}

} // namespace ligero::core::preprocessing::detail
