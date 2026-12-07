#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/ff/field_traits.hpp>

namespace ligero::core::hybrid::detail {

/** Bounded, chronological row encoding with the original column hash stream. */
template <ff::FiniteField Field, typename Hasher = vm::zkp::sha256>
class batched_commitment {
public:
    using digest_type = typename Hasher::digest;
    static constexpr size_t limbs_per_field = ff::field_traits<Field>::num_u64_limbs;
    static constexpr size_t max_batch_bytes = 64u * 1024u * 1024u;

    batched_commitment(webgpu_context& gpu, std::vector<digest_type>& sink,
                       encoded_rows* cache, size_t requested_rows, bool skip_hash = false)
        : gpu_(gpu), sink_(sink), cache_(cache), skip_hash_(skip_hash),
          message_bytes_(size_t(gpu.padding_size()) * limbs_per_field * sizeof(uint64_t)),
          row_bytes_(size_t(gpu.encoding_size()) * limbs_per_field * sizeof(uint64_t)) {
        if (!requested_rows) throw std::invalid_argument("Empty encoding batch");
        WGPULimits limits = WGPU_LIMITS_INIT;
        if (!wgpuDeviceGetLimits(gpu.device(), &limits))
            throw std::runtime_error("Cannot query encoding batch device limits");
        const auto byte_limit = std::min({uint64_t(max_batch_bytes), limits.maxBufferSize,
                                         uint64_t(limits.maxStorageBufferBindingSize)});
        if (!row_bytes_ || byte_limit / row_bytes_ < 3)
            throw std::runtime_error("Encoding batch cannot hold a quadratic event");
        // Keep every event intact, even when a caller requests a one-row batch.
        capacity_ = std::min({std::max(size_t{3}, requested_rows),
                              size_t(byte_limit / row_bytes_),
                              size_t(limits.maxComputeWorkgroupsPerDimension)});
        if (capacity_ < 3) throw std::runtime_error("Encoding batch exceeds dispatch limits");
        host_.resize(capacity_ * message_bytes_ / sizeof(uint64_t));
        messages_ = gpu.make_device_buffer(capacity_ * message_bytes_);
        encoded_ = gpu.make_device_buffer(capacity_ * row_bytes_);
        rows_.reserve(capacity_);
        hash_bindings_.reserve(capacity_);
        if (!skip_hash_) gpu.sha256_init(gpu.encoding_size());
        for (size_t row = 0; row < capacity_; ++row) {
            rows_.push_back(encoded_.slice_bytes(row * row_bytes_, row_bytes_));
            if (!skip_hash_) hash_bindings_.push_back(gpu.bind_sha256_buffer(rows_.back()));
        }
        if (!skip_hash_) {
        digest_ = gpu.make_device_buffer(gpu.encoding_size() * sizeof(digest_type));
        context_ = gpu.make_device_buffer(
            gpu.encoding_size() * sizeof(typename webgpu_context::sha256_context));
        context_binding_ = gpu.bind_sha256_context(context_, digest_);
        gpu.sha256_digest_init(context_binding_);
        }
    }

    // Export receives the row component and a zeroed padded-message limb span.
    // Stage 1 must export its existing random padding; Stage 2 exports only the
    // logical message, leaving all encoding padding zero.
    template <typename Export>
    void append_event(size_t kind, Export&& export_row) {
        if (kind != 1 && kind != 3) throw std::invalid_argument("Invalid encoding batch event");
        if (finished_) throw std::logic_error("Encoding batch is already finalized");
        if (pending_rows_ + kind > capacity_) flush();
        const size_t row_limbs = message_bytes_ / sizeof(uint64_t);
        for (size_t component = 0; component < kind; ++component) {
            auto out = std::span<uint64_t>(host_).subspan(
                (pending_rows_ + component) * row_limbs, row_limbs);
            std::fill(out.begin(), out.end(), uint64_t{0});
            export_row(component, out);
        }
        events_.push_back(kind);
        pending_rows_ += kind;
    }

    void finish() {
        if (finished_) throw std::logic_error("Encoding batch is already finalized");
        flush();
        if (cache_) cache_->require_complete();
        if (!skip_hash_) {
            gpu_.sha256_digest_final(context_binding_);
            sink_ = gpu_.template copy_to_host<digest_type>(digest_);
        } else sink_.clear();
        finished_ = true;
    }

private:
    void flush() {
        if (!pending_rows_) return;
        // One compact host upload avoids transferring the zero codeword suffix.
        // Queue order ensures the previous batch is consumed before reuse.
        gpu_.write_buffer(messages_, host_.data(),
                          pending_rows_ * message_bytes_ / sizeof(uint64_t));
        auto command_encoder = wgpuDeviceCreateCommandEncoder(gpu_.device(), nullptr);
        for (size_t row = 0; row < pending_rows_; ++row) {
            wgpuCommandEncoderCopyBufferToBuffer(command_encoder, messages_.get(),
                row * message_bytes_, encoded_.get(), row * row_bytes_, message_bytes_);
            wgpuCommandEncoderClearBuffer(command_encoder, encoded_.get(),
                row * row_bytes_ + message_bytes_, row_bytes_ - message_bytes_);
        }
        auto pass = wgpuCommandEncoderBeginComputePass(command_encoder, nullptr);
        gpu_.encode_ntt_batch_device_kernel(pass,
            gpu_.bind_ntt(encoded_.slice_bytes(0, pending_rows_ * row_bytes_)), pending_rows_);
        wgpuComputePassEncoderEnd(pass);
        wgpuComputePassEncoderRelease(pass);
        if (cache_) {
            size_t first = 0;
            for (auto kind : events_) {
                cache_->append(command_encoder,
                    std::span<const webgpu::buffer_view>(rows_).subspan(first, kind));
                first += kind;
            }
        }
        auto command = wgpuCommandEncoderFinish(command_encoder, nullptr);
        wgpuCommandEncoderRelease(command_encoder);
        gpu_.submit(command);
        // Keep the byte stream exactly equal to the reference path: each
        // physical row updates the same per-column SHA context in event order.
        if (!skip_hash_) for (size_t row = 0; row < pending_rows_; ++row)
            gpu_.sha256_digest_update(context_binding_, hash_bindings_[row]);
        pending_rows_ = 0;
        events_.clear();
    }

    webgpu_context& gpu_;
    std::vector<digest_type>& sink_;
    encoded_rows* cache_;
    size_t message_bytes_, row_bytes_, capacity_ = 0, pending_rows_ = 0;
    bool finished_ = false, skip_hash_ = false;
    std::vector<uint64_t> host_;
    std::vector<size_t> events_;
    webgpu::buffer_view messages_, encoded_, context_, digest_;
    webgpu::buffer_binding context_binding_;
    std::vector<webgpu::buffer_view> rows_;
    std::vector<webgpu::buffer_binding> hash_bindings_;
};

} // namespace ligero::core::hybrid::detail
