/*
 * Copyright (C) 2023-2025 Ligero, Inc.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <cstddef>
#include <variant>
#include <vector>

#include <ligetron/core/preprocessing/sampled_row.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/webgpu/buffer_view.hpp>
#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

/**
 * Collects selected codeword columns from encoded field rows into tagged proof records.
 *
 * The builder groups consecutive `sample()` calls terminated by one `sync_to()` call into
 * a sampling state. Each call to `run()` represents one logical pipeline event and appends
 * exactly one `sampled_row` to every configured state's destination. The record's payload is
 * field-row-major in the same order as the state's `sample()` calls.
 *
 * Device-to-host copies are batched independently of logical records. A record is inserted
 * into its destination immediately, while its sampled limbs may be filled by a later batch;
 * one record may also span two batches. Callers must therefore not consume the records until
 * `shutdown()` has returned.
 *
 * Multiple samplers may share a destination to preserve interleaved event order. Appending is
 * safe, including destination-vector reallocation, because pending work stores record indices.
 * The destination must outlive the sampler and must not be cleared, reordered, or have records
 * erased between `run()` and `shutdown()`.
 *
 * The caller is responsible for:
 * - initializing the context's sampling indices before building;
 * - keeping the context, source buffers, and destinations alive through `shutdown()`;
 * - matching the number and meaning of `sample()` calls to the chosen tag; and
 * - updating each source buffer to the current logical row before calling `run()`.
 *
 * For example, a quadratic witness state is configured with left, right, and product buffers,
 * in that order, followed by `sync_to(dst, stage1_quadratic_witness)`. Every subsequent `run()`
 * then appends one three-field-row record to `dst`.
 */
class sampler {
    // Number of gathered field rows retained before a device-to-host copy.
    static constexpr size_t num_sampling_before_sync = 32;

    struct sampling_state {
        std::vector<webgpu::buffer_view> src_;
        webgpu::buffer_view cache_;
        std::vector<sampled_row>* dst_ = nullptr;
        sampled_row_tag tag_;
        std::vector<webgpu::buffer_binding> bind_;
        std::vector<size_t> pending_record_indices_;
        uint32_t sampling_count_ = 0;
    };

    struct pop_state {
        webgpu::buffer_view to_;
        std::span<const uint32_t> host_buf_;
        uint32_t sampling_count_;
    };

    using state_type = std::variant<sampling_state, pop_state>;
    
    void sync_device_to_host(sampling_state&);
public:
    struct builder {
        /**
         * Starts a sampler configuration.
         *
         * `sampling_size` is the number of selected codeword columns gathered from every source
         * field row. It must be nonzero and agree with the sampling indices configured in `ctx`.
         */
        builder(webgpu_context& ctx, uint32_t sampling_size);

        /**
         * Adds one encoded field-row buffer to the current output record.
         *
         * Calls are ordered: the first source becomes the first field row in
         * `sampled_row::flattened_limbs`, followed by each later source.
         */
        builder& sample(webgpu::buffer_view src);

        /**
         * Completes the current group of source rows and assigns its destination and tag.
         *
         * At least one `sample()` must precede this call. The caller must ensure the number of
         * grouped source rows equals `sampled_row_field_count(tag)`.
         */
        builder& sync_to(std::vector<sampled_row>& dst, sampled_row_tag tag);

        /**
         * Finalizes the configuration. Every preceding `sample()` group must end in `sync_to()`.
         */
        sampler build();

    private:
        webgpu_context& ctx_;
        uint32_t sampling_size_;
        std::optional<sampling_state> curr_state_;
        std::vector<state_type> states_;
    };

    sampler();

    /**
     * Samples one logical event from every configured state.
     *
     * One tagged record is appended synchronously to each destination, so calls across sampler
     * instances establish the proof-record order even when their GPU readbacks happen later.
     */
    sampler& run();

    /**
     * Flushes partial readback batches and waits until every appended record is complete.
     *
     * Call this after the final `run()` and before reading or serializing any destination.
     */
    sampler& shutdown();

private:
    webgpu_context* ctx_;
    uint32_t sampling_size_;
    std::vector<state_type> states_;
};

} // namespace ligero::core::preprocessing::detail
