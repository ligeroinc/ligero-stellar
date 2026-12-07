#pragma once

#include <array>
#include <span>
#include <stdexcept>
#include <vector>

#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/core/hybrid/detail/batched_commitment.hpp>
#include <ligetron/core/preprocessing/detail/commitment.hpp>
#include <ligetron/core/preprocessing/detail/encoder.hpp>

namespace ligero::core::hybrid::detail {

/** Encode and commit b = R^T A with exactly the replay backend's row layout. */
template <ff::FiniteField Field>
void commit_coefficients(webgpu_context& gpu, std::span<const Field> b,
                         const std::vector<uint32_t>& layout, std::vector<digest>& digests,
                         proof& sink, encoded_rows* cache, size_t encode_batch_rows = 64) {
    size_t row_count = 0;
    for (auto kind : layout) {
        if (kind != 1 && kind != 3) throw std::invalid_argument("Invalid coefficient event");
        row_count += kind;
    }
    if (b.empty() || (b.size() - 1) / gpu.message_size() != row_count ||
        (b.size() - 1) % gpu.message_size())
        throw std::invalid_argument("Coefficient vector differs from trusted row layout");
    if (encode_batch_rows) {
        batched_commitment<Field> commitment(gpu, digests, cache, encode_batch_rows);
        constexpr size_t limbs = ff::field_traits<Field>::num_u64_limbs;
        size_t column = 1;
        for (auto kind : layout) {
            commitment.append_event(kind, [&](size_t, std::span<uint64_t> out) {
                for (size_t i = 0; i < gpu.message_size(); ++i)
                    b[column++].export_limbs(out.begin() + i * limbs, limbs);
            });
        }
        commitment.finish();
        sink.instance_sum = b[0].export_limbs();
        return;
    }
    std::array<webgpu::buffer_view, 3> rows;
    for (auto& row : rows) row = gpu.make_codeword_buffer();
    using preprocessing::detail::encoder;
    auto linear = encoder::builder(gpu).encode(rows[0]).build();
    auto quadratic = encoder::builder(gpu).encode(rows[0]).encode(rows[1]).encode(rows[2]).build();
    gpu.sha256_init(gpu.encoding_size());
    preprocessing::detail::chronological_witness_commitment<vm::zkp::sha256> commitment;
    commitment.initialize(gpu, std::span<const webgpu::buffer_view>(rows).first(1), rows, digests);
    constexpr size_t limbs_per_field = ff::field_traits<Field>::num_u64_limbs;
    std::vector<uint64_t> limbs(gpu.message_size() * limbs_per_field);
    size_t column = 1;
    for (auto kind : layout) {
        for (size_t component = 0; component < kind; ++component) {
            std::fill(limbs.begin(), limbs.end(), uint64_t{0});
            for (size_t i = 0; i < gpu.message_size(); ++i)
                b[column++].export_limbs(limbs.begin() + i * limbs_per_field, limbs_per_field);
            // Stage-2 padding is zero, unlike the witness matrix's random padding.
            gpu.write_buffer_clear(rows[component], limbs.data(), limbs.size());
        }
        if (kind == 1) linear.run();
        else quadratic.run();
        if (cache) cache->append(std::span<const webgpu::buffer_view>(rows).first(kind));
        if (kind == 1) commitment.commit_linear();
        else commitment.commit_quadratic();
    }
    if (cache) cache->require_complete();
    commitment.finish();
    sink.instance_sum = b[0].export_limbs();
}

} // namespace ligero::core::hybrid::detail
