/*
 * Copyright (C) 2023-2026 Ligero, Inc.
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
#include <span>
#include <vector>

#include <ligetron/core/preprocessing/detail/sha256_hasher.hpp>
#include <ligetron/webgpu/buffer_binding.hpp>
#include <ligetron/webgpu/buffer_view.hpp>

#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

/**
 * Commits linear and quadratic witness rows to one chronological transcript.
 *
 * Both row shapes update the same SHA-256 context, so calls to `commit_linear()` and
 * `commit_quadratic()` must follow witness-matrix event order.
 *
 * Note: the transcript currently commits payload order but not tags or record boundaries. If a
 * future check needs that framing to be cryptographically bound, prepend a domain-separated tag
 * before each event so the same payload stream cannot be interpreted with different boundaries.
 */
template <typename Hasher>
class chronological_witness_commitment {
public:
    using digest_type = typename Hasher::digest;

    void initialize(webgpu_context& executor, std::span<const webgpu::buffer_view> linear,
                    std::span<const webgpu::buffer_view> quadratic,
                    std::vector<digest_type>& sink) {
        executor_ = &executor;
        sink_ = &sink;

        const size_t bytes = executor.encoding_size() * sizeof(digest_type);
        digest_ = executor.make_device_buffer(bytes);
        context_ = executor.make_device_buffer(
            executor.encoding_size() * sizeof(typename webgpu_context::sha256_context));
        context_binding_ = executor.bind_sha256_context(context_, digest_);

        for (auto buffer : linear) {
            linear_bindings_.push_back(executor.bind_sha256_buffer(buffer));
        }
        for (auto buffer : quadratic) {
            quadratic_bindings_.push_back(executor.bind_sha256_buffer(buffer));
        }

        executor.sha256_digest_init(context_binding_);
    }

    void commit_linear() { commit(linear_bindings_); }
    void commit_quadratic() { commit(quadratic_bindings_); }

    void finish() {
        executor_->sha256_digest_final(context_binding_);
        *sink_ = executor_->template copy_to_host<digest_type>(digest_);
    }

private:
    void commit(const std::vector<webgpu::buffer_binding>& bindings) {
        for (const auto& binding : bindings) {
            executor_->sha256_digest_update(context_binding_, binding);
        }
    }

    webgpu_context* executor_ = nullptr;
    std::vector<digest_type>* sink_ = nullptr;
    std::vector<webgpu::buffer_binding> linear_bindings_, quadratic_bindings_;
    webgpu::buffer_view context_, digest_;
    webgpu::buffer_binding context_binding_;
};

/** A commitment over one ordered set of rows for every matrix batch. */
template <typename Hasher>
class flat_row_commitment {
public:
    using digest_type = typename Hasher::digest;

    void initialize(webgpu_context& executor, std::span<const webgpu::buffer_view> rows,
                    std::vector<digest_type>& sink) {
        executor_ = &executor;
        sink_ = &sink;

        auto builder = sha256_hasher::builder(executor);
        for (auto buffer : rows) {
            builder.hash(buffer);
        }

        digest_ = executor.make_device_buffer(executor.encoding_size() * sizeof(digest_type));
        hasher_ = builder.build(digest_);
    }

    void commit() { hasher_.run(); }

    void finish() {
        hasher_.shutdown();
        *sink_ = executor_->template copy_to_host<digest_type>(digest_);
    }

private:
    webgpu_context* executor_ = nullptr;
    std::vector<digest_type>* sink_ = nullptr;
    sha256_hasher hasher_;
    webgpu::buffer_view digest_;
};

} // namespace ligero::core::preprocessing::detail
