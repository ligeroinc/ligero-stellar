#pragma once

#include <algorithm>
#include <array>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <ligetron/core/hybrid/detail/derived_rows.hpp>

namespace ligero::core::hybrid::detail {

// Submit all copies for one event together. Queue ordering keeps scratch-buffer
// writes, these copies, and the following kernels in their original order.
inline void copy_encoded_rows(webgpu_context& gpu,
                              std::span<const webgpu::buffer_view> from,
                              std::span<const webgpu::buffer_view> to) {
    if (from.size() != to.size()) throw std::invalid_argument("Encoded row copy count mismatch");
    for (size_t i = 0; i < from.size(); ++i) {
        if (from[i].size() != to[i].size())
            throw std::invalid_argument("Encoded row copy size mismatch");
    }
    if (from.empty()) return;
    auto encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
    for (size_t i = 0; i < from.size(); ++i) {
        wgpuCommandEncoderCopyBufferToBuffer(encoder, from[i].get(), from[i].offset(),
                                             to[i].get(), to[i].offset(), from[i].size());
    }
    auto command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    gpu.submit(command);
}

/** Exact committed codewords, including padding, in trusted event order. */
class encoded_rows {
public:
    static constexpr size_t default_chunk_bytes = 64u * 1024u * 1024u;

    encoded_rows(webgpu_context& gpu, const std::vector<uint32_t>& layout,
                 size_t chunk_bytes = default_chunk_bytes)
        : gpu_(gpu), layout_(layout),
          row_bytes_(size_t(gpu.encoding_size()) * webgpu_context::device_bignum_type::num_bytes) {
        WGPULimits limits = WGPU_LIMITS_INIT;
        if (!wgpuDeviceGetLimits(gpu.device(), &limits))
            throw std::runtime_error("Cannot query encoded cache device limits");
        alignment_ = limits.minStorageBufferOffsetAlignment;
        chunk_bytes_ = std::min({uint64_t(chunk_bytes), limits.maxBufferSize,
                                uint64_t(limits.maxStorageBufferBindingSize)});
        if (!row_bytes_ || !alignment_ || row_bytes_ % alignment_ || chunk_bytes_ < row_bytes_)
            throw std::runtime_error("Encoded cache row exceeds device or chunk limits");
        offsets_.push_back(0);
        for (auto kind : layout_) {
            if ((kind != 1 && kind != 3) || offsets_.back() > SIZE_MAX - kind)
                throw std::invalid_argument("Invalid encoded cache row schedule");
            offsets_.push_back(offsets_.back() + kind);
        }
        if (offsets_.back() > SIZE_MAX / row_bytes_)
            throw std::overflow_error("Encoded cache size overflow");
        rows_.reserve(offsets_.back());
        const size_t rows_per_slab = chunk_bytes_ / row_bytes_;
        while (rows_.size() < offsets_.back()) {
            const size_t count = std::min(rows_per_slab, offsets_.back() - rows_.size());
            auto slab = gpu_.make_device_buffer(count * row_bytes_);
            for (size_t i = 0; i < count; ++i)
                rows_.push_back(slab.slice_bytes(i * row_bytes_, row_bytes_));
        }
    }

    void append(std::span<const webgpu::buffer_view> rows) {
        copy_encoded_rows(gpu_, rows, next_event_rows(rows));
        ++next_event_;
    }

    // Record after the producing compute pass in a caller-owned encoder. The
    // caller must submit it before reading the cache or reusing source buffers
    // through queue writes. Later commands in this encoder may reuse them:
    // the copies retain their position in the command stream.
    void append(WGPUCommandEncoder encoder, std::span<const webgpu::buffer_view> rows) {
        if (!encoder) throw std::invalid_argument("Encoded cache needs a command encoder");
        const auto targets = next_event_rows(rows);
        for (size_t i = 0; i < rows.size(); ++i) {
            wgpuCommandEncoderCopyBufferToBuffer(encoder, rows[i].get(), rows[i].offset(),
                                                 targets[i].get(), targets[i].offset(), rows[i].size());
        }
        ++next_event_;
    }

    void require_complete() const {
        if (next_event_ != layout_.size()) throw std::runtime_error("Encoded cache is incomplete");
    }

    // Reuse the fixed device allocation for a new witness. Every event must be
    // overwritten before readers can access it again; stale rows are never
    // exposed as a complete cache. GPU queue ordering preserves earlier reads.
    void reset() noexcept { next_event_ = 0; }

    std::span<const webgpu::buffer_view> event(size_t index) const {
        require_complete();
        if (index >= layout_.size()) throw std::out_of_range("Encoded cache event index");
        return std::span<const webgpu::buffer_view>(rows_).subspan(offsets_[index], layout_[index]);
    }

    size_t bytes() const { return row_bytes_ * rows_.size(); }
    size_t row_count() const { return rows_.size(); }
    const std::vector<uint32_t>& layout() const { return layout_; }
    std::span<const webgpu::buffer_view> rows() const {
        require_complete();
        return rows_;
    }

    // sampling_init must have installed the transcript-derived indices first.
    // Chunked readback preserves record boundaries even when a quadratic event
    // crosses a chunk or slab boundary. Destination offsets are aligned, and
    // the sampling kernel's uint32 dynamic offset is always zero.
    void sample(size_t sample_count, bool stage1, std::vector<preprocessing::sampled_row>& out,
                size_t max_rows_per_chunk = SIZE_MAX) const {
        require_complete();
        // The existing sampling shader is compiled for the protocol's fixed
        // sample count; smaller bindings would not match its uniform layout.
        if (sample_count != vm::params::sample_size || sample_count > gpu_.encoding_size())
            throw std::invalid_argument("Invalid encoded cache sample count");
        const size_t sample_bytes = sample_count * webgpu_context::device_bignum_type::num_bytes;
        const size_t stride = ((sample_bytes + alignment_ - 1) / alignment_) * alignment_;
        const size_t rows_per_chunk = std::min(chunk_bytes_ / stride, max_rows_per_chunk);
        if (!rows_per_chunk) throw std::runtime_error("Sampled row exceeds cache chunk limit");
        const size_t sample_words = sample_bytes / sizeof(uint32_t);
        using enum preprocessing::sampled_row_tag;
        out.clear();
        out.reserve(layout_.size());
        for (auto kind : layout_) {
            const auto tag = stage1
                ? (kind == 1 ? stage1_linear_witness : stage1_quadratic_witness)
                : (kind == 1 ? stage2_linear_randomness : stage2_quadratic_randomness);
            out.push_back({.tag = tag});
            out.back().flattened_limbs.reserve(kind * sample_words);
        }
        size_t event_index = 0, component = 0;
        for (size_t first = 0; first < rows_.size();) {
            const size_t count = std::min(rows_per_chunk, rows_.size() - first);
            auto gathered = gpu_.make_device_buffer(count * stride);
            for (size_t i = 0; i < count; ++i) {
                auto binding = gpu_.bind_sampling(rows_[first + i],
                    gathered.slice_bytes(i * stride, sample_bytes));
                gpu_.sample_gather(binding, 0);
            }
            const auto words = gpu_.copy_to_host<uint32_t>(gathered);
            for (size_t i = 0; i < count; ++i) {
                const auto begin = words.begin() + i * (stride / sizeof(uint32_t));
                auto& limbs = out[event_index].flattened_limbs;
                limbs.insert(limbs.end(), begin, begin + sample_words);
                if (++component == layout_[event_index]) { ++event_index; component = 0; }
            }
            first += count;
        }
    }

private:
    std::span<const webgpu::buffer_view> next_event_rows(
            std::span<const webgpu::buffer_view> rows) const {
        if (next_event_ >= layout_.size() || rows.size() != layout_[next_event_])
            throw std::runtime_error("Encoded cache event differs from trusted schedule");
        for (const auto& row : rows)
            if (row.size() != row_bytes_)
                throw std::invalid_argument("Encoded row copy size mismatch");
        return std::span<const webgpu::buffer_view>(rows_).subspan(offsets_[next_event_], rows.size());
    }

    webgpu_context& gpu_;
    std::vector<uint32_t> layout_;
    std::vector<size_t> offsets_;
    std::vector<webgpu::buffer_view> rows_;
    size_t row_bytes_, chunk_bytes_, alignment_, next_event_ = 0;
};

template <ff::FiniteField Field>
void derive_cached_rows(webgpu_context& gpu, const challenges<Field>& randomness,
                        const encoded_rows& values, const encoded_rows& coefficients, proof& sink) {
    values.require_complete();
    coefficients.require_complete();
    if (values.layout() != coefficients.layout())
        throw std::invalid_argument("Encoded matrix schedules differ");
    // Reuse six bindings across every event instead of creating thousands of
    // bind groups. These device copies replace VM replay and row encoding.
    std::array<webgpu::buffer_view, 6> scratch;
    for (auto& row : scratch) row = gpu.make_codeword_buffer();
    derived_rows<Field> tests(gpu, randomness,
        std::span<const webgpu::buffer_view>(scratch).first(3),
        std::span<const webgpu::buffer_view>(scratch).last(3));
    for (size_t event = 0; event < values.layout().size(); ++event) {
        const auto v = values.event(event), c = coefficients.event(event);
        std::array<webgpu::buffer_view, 6> sources, targets;
        for (size_t i = 0; i < v.size(); ++i) {
            sources[i] = v[i]; targets[i] = scratch[i];
            sources[v.size() + i] = c[i]; targets[v.size() + i] = scratch[3 + i];
        }
        copy_encoded_rows(gpu, std::span<const webgpu::buffer_view>(sources).first(2 * v.size()),
                          std::span<const webgpu::buffer_view>(targets).first(2 * v.size()));
        if (v.size() == 1) tests.linear();
        else tests.quadratic();
    }
    tests.copy_to(sink);
}

} // namespace ligero::core::hybrid::detail
