#pragma once

#include <array>
#include <span>
#include <stdexcept>
#include <vector>

#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/core/preprocessing/detail/encoder.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <ligetron/ff/power_sequence.hpp>
#include <wgpu.hpp>

namespace ligero::core::hybrid::detail {

/** The five witness-only aggregates. No matrix or lookup rows are allocated. */
template <ff::FiniteField Field>
class derived_rows {
public:
    derived_rows(webgpu_context& executor, const challenges<Field>& randomness,
                 std::span<const webgpu::buffer_view> values,
                 std::span<const webgpu::buffer_view> coefficients,
                 bool factor_fingerprint = true)
        : executor_(executor), factor_fingerprint_(factor_fingerprint),
          code1_powers_(randomness.code1, 1u), code2_powers_(randomness.code2, 1u),
          quadratic_powers_(randomness.quadratic, 1u) {
        for (auto& buffer : output_) {
            buffer = executor_.make_codeword_buffer();
            executor_.clear_buffer(buffer);
        }
        base_powers_ = executor_.make_codeword_buffer();
        if (!factor_fingerprint_) scaled_powers_ = executor_.make_codeword_buffer();
        constexpr auto limbs_per_field = ff::field_traits<Field>::num_u64_limbs;
        std::vector<uint64_t> limbs(executor.message_size() * limbs_per_field);
        Field power = randomness.s;
        auto out = limbs.begin();
        for (size_t i = 0; i < executor.message_size(); ++i) {
            power.export_limbs(out, limbs_per_field);
            out += limbs_per_field;
            power *= randomness.s;
        }
        executor_.write_buffer_clear(base_powers_, limbs.data(), limbs.size());
        powers_encoder_ = preprocessing::detail::encoder::builder(executor)
                              .encode(base_powers_).build();
        powers_encoder_.run();
        if (factor_fingerprint_)
            scale_binding_ = executor_.bind_eltwise2(base_powers_, output_[4]);
        else
            scale_binding_ = executor_.bind_eltwise2(base_powers_, scaled_powers_);
        Field::powm_ui(row_stride_, randomness.s, static_cast<uint32_t>(executor.message_size()));
        for (size_t i = 0; i < 3; ++i) {
            code1_bindings_[i] = executor_.bind_eltwise2(values[i], output_[0]);
            code2_bindings_[i] = executor_.bind_eltwise2(coefficients[i], output_[1]);
            linear_bindings_[i] = executor_.bind_eltwise3(values[i], coefficients[i], output_[2]);
            fingerprint_bindings_[i] = factor_fingerprint_
                ? executor_.bind_eltwise2(coefficients[i], output_[4])
                : executor_.bind_eltwise3(coefficients[i], scaled_powers_, output_[4]);
        }
        quadratic_binding_ =
            executor_.bind_eltwise4(values[0], values[1], values[2], output_[3]);
    }

    void linear() { accumulate(0); }

    void quadratic() {
        for (size_t row = 0; row < 3; ++row) {
            accumulate(row);
        }
        const Field challenge = quadratic_powers_.next();
        executor_.EltwiseQuadraticTest(quadratic_binding_, challenge.data());
    }

    void copy_to(proof& sink) const {
        // The common encoded s-power row is multiplied once after aggregation.
        // Repeated readbacks must not multiply the fingerprint a second time.
        if (!finalized_) {
            if (factor_fingerprint_) executor_.EltwiseMultAssignMod(scale_binding_);
            finalized_ = true;
        }
        sink.code1 = executor_.template copy_to_host<uint32_t>(output_[0]);
        sink.code2 = executor_.template copy_to_host<uint32_t>(output_[1]);
        sink.linear = executor_.template copy_to_host<uint32_t>(output_[2]);
        sink.quadratic = executor_.template copy_to_host<uint32_t>(output_[3]);
        sink.fingerprint = executor_.template copy_to_host<uint32_t>(output_[4]);
    }

private:
    void accumulate(size_t row) {
        if (finalized_) throw std::logic_error("Cannot append to finalized hybrid tests");
        // Each sequence advances across every physical row, without a reset
        // when switching between linear rows and quadratic triples.
        const Field alpha = code1_powers_.next();
        const Field beta = code2_powers_.next();
        executor_.EltwiseFMAMod(code1_bindings_[row], alpha.data());
        executor_.EltwiseFMAMod(code2_bindings_[row], beta.data());
        executor_.EltwiseFMAMod(linear_bindings_[row]);
        if (factor_fingerprint_) {
            executor_.EltwiseFMAMod(fingerprint_bindings_[row], row_scale_.data());
        } else {
            executor_.EltwiseMultMod(scale_binding_, row_scale_.data());
            executor_.EltwiseFMAMod(fingerprint_bindings_[row]);
        }
        row_scale_ *= row_stride_;
    }

    webgpu_context& executor_;
    bool factor_fingerprint_;
    mutable bool finalized_ = false;
    ff::power_sequence<Field> code1_powers_, code2_powers_, quadratic_powers_;
    std::array<webgpu::buffer_view, 5> output_;
    std::array<webgpu::buffer_binding, 3> code1_bindings_, code2_bindings_;
    std::array<webgpu::buffer_binding, 3> linear_bindings_, fingerprint_bindings_;
    webgpu::buffer_binding quadratic_binding_, scale_binding_;
    webgpu::buffer_view base_powers_, scaled_powers_;
    preprocessing::detail::encoder powers_encoder_;
    Field row_scale_{1u}, row_stride_{};
};

} // namespace ligero::core::hybrid::detail
