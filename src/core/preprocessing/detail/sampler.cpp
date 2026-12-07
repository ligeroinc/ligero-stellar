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

#include <ligetron/core/preprocessing/detail/sampler.hpp>
#include <prelude.hpp>
#include <stdexcept>
#include <wgpu.hpp>

namespace ligero::core::preprocessing::detail {

sampler::builder::builder(webgpu_context& ctx, uint32_t sampling_size)
    : ctx_(ctx), sampling_size_(sampling_size) {}

sampler::builder& sampler::builder::sample(webgpu::buffer_view from) {
    if (!curr_state_) {
        auto cache = ctx_.make_device_buffer(num_sampling_before_sync * sampling_size_ *
                                             webgpu_context::device_bignum_type::num_bytes);
        curr_state_.emplace(sampling_state{.cache_ = std::move(cache), .sampling_count_ = 0});
    }
    curr_state_->src_.push_back(from);
    curr_state_->bind_.push_back(ctx_.bind_sampling(from, curr_state_->cache_));
    return *this;
}

sampler::builder& sampler::builder::sync_to(std::vector<sampled_row>& dst,
                                            sampled_row_tag tag) {
    if (!curr_state_) {
        throw std::invalid_argument("Unexpected call to sampling without source");
    }
    if (curr_state_->src_.size() != sampled_row_field_count(tag)) {
        throw std::invalid_argument("Sampled source count does not match row tag");
    }

    curr_state_->dst_ = &dst;
    curr_state_->tag_ = tag;
    states_.emplace_back(std::move(curr_state_.value()));
    curr_state_ = std::nullopt;
    return *this;
}

// sampler::builder& sampler::builder::pop_write_to(std::span<const uint32_t> data,
//                                                  webgpu::buffer_view to) {
//     states_.emplace_back(pop_state{.to_ = to, .host_buf_ = data, .sampling_count_ = 0});
//     return *this;
// }

sampler sampler::builder::build() {
    assert(sampling_size_ != 0);
    if (curr_state_) {
        throw std::invalid_argument("Sampling sources must end with sync_to");
    }

    sampler s;
    s.ctx_           = &ctx_;
    s.sampling_size_ = sampling_size_;
    s.states_        = std::move(states_);
    return s;
}

sampler::sampler() : ctx_(nullptr), sampling_size_(0), states_() {}

void sampler::sync_device_to_host(sampling_state& state) {
    if (state.sampling_count_ == 0) {
        assert(state.pending_record_indices_.empty());
        return;
    }

    const size_t sampled_row_u32_size =
        sampling_size_ * webgpu_context::device_bignum_type::num_limbs;
    const size_t offset_in_bytes =
        state.sampling_count_ * sampling_size_ * webgpu_context::device_bignum_type::num_bytes;
    auto host_vec = ctx_->template copy_to_host<uint32_t>(state.cache_.slice(0, offset_in_bytes));
    assert(host_vec.size() == state.pending_record_indices_.size() * sampled_row_u32_size);

    for (size_t i = 0; i < state.pending_record_indices_.size(); ++i) {
        auto& record = (*state.dst_)[state.pending_record_indices_[i]];
        const auto begin = host_vec.begin() + i * sampled_row_u32_size;
        record.flattened_limbs.insert(record.flattened_limbs.end(), begin,
                                      begin + sampled_row_u32_size);
    }

    // Reset counters
    state.sampling_count_ = 0;
    state.pending_record_indices_.clear();
    ctx_->clear_buffer(state.cache_);
}

sampler& sampler::run() {
    for (auto& state : states_) {
        std::visit(prelude::overloaded{
                       [this](sampling_state& state) {
                           const size_t record_index = state.dst_->size();
                           state.dst_->push_back(sampled_row{.tag = state.tag_});
                           state.dst_->back().flattened_limbs.reserve(
                               state.src_.size() * sampling_size_ *
                               webgpu_context::device_bignum_type::num_limbs);

                           for (auto bind : state.bind_) {
                               state.pending_record_indices_.push_back(record_index);
                               ctx_->sample_gather(bind, state.sampling_count_);
                               if (++state.sampling_count_ >= num_sampling_before_sync) {
                                   sync_device_to_host(state);
                               }
                           }
                       },
                       [this](pop_state& state) {
                           const uint32_t u32_offset =
                               state.sampling_count_ * sampling_size_ *  webgpu_context::device_bignum_type::num_limbs;
                           const uint32_t u32_count =
                                sampling_size_ * webgpu_context::device_bignum_type::num_limbs;
                           assert(state.host_buf_.size() >= u32_offset + u32_count);
                           ctx_->write_buffer(state.to_, state.host_buf_.data() + u32_offset,
                                              u32_count);
                           ++state.sampling_count_;
                       }},
                   state);
    }

    return *this;
}

sampler& sampler::shutdown() {
    for (auto& state : states_) {
        std::visit(prelude::overloaded{[this](sampling_state& s) {
                                           sync_device_to_host(s);
                                           assert(s.sampling_count_ == 0);
                                           assert(s.pending_record_indices_.empty());
                                       },
                                       [this](pop_state& s) {
                                           const uint32_t u32_offset =
                                               s.sampling_count_ * sampling_size_ *
                                               webgpu_context::device_bignum_type::num_limbs;
                                           assert(u32_offset == s.host_buf_.size());
                                       }},
                   state);
    }
    ctx_->device_synchronize();
    return *this;
}

} // namespace ligero::core::preprocessing::detail
