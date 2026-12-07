#include <ligetron/core/preprocessing/detail/modexp.hpp>

namespace ligero::core::preprocessing::detail {

modexp::modexp() : ctx_(nullptr) {}

void modexp::powm() {
    assert(ctx_);
    assert(precomp_binding_.get() && powm2_binding_.get());
    ctx_->EltwisePowMod(precomp_binding_, powm2_binding_);
}

void modexp::mul_powm() {
    assert(ctx_);
    assert(precomp_binding_.get() && powm3_binding_.get());
    ctx_->EltwiseMultPowMod(precomp_binding_, powm3_binding_);    
}

void modexp::mac_powm() {
    assert(ctx_);
    assert(precomp_binding_.get() && powm2_binding_.get());
    ctx_->EltwiseAccumulateMultPowMod(precomp_binding_, powm3_binding_);    
}

void modexp::shutdown() {}

} // namespace ligero::core::preprocessing::detail
