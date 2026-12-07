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

#include <cassert>
#include <cstdint>
#include <deque>
#include <optional>
#include <utility>
#include <vector>

namespace ligero::core::preprocessing {

/**
 * Streams randomness entries into fixed-width preprocessing-matrix rows.
 *
 * Physical witness columns start at one. Column zero is the affine column for
 * instance terms. An affine entry is an ordinary preprocessing-matrix entry:
 * it stays at its stream position and can be adjacent to entries from any
 * physical witness column.
 */
template <typename Element>
class preprocessing_matrix_stream {
public:
    using value_type = Element;
    using row_type = std::vector<value_type>;

    explicit preprocessing_matrix_stream(uint32_t row_size)
        : row_size_(row_size), global_column_(1u), constant_column_count_(1u), entry_count_(0u) {
        partial_row_.reserve(row_size_);
        // Column identifiers are consecutive; the identifier is the index.
        column_counts_.push_back(0u);
    }

    ~preprocessing_matrix_stream() { assert(ready_rows_.empty()); }

    template <typename Witness>
        requires requires(Witness witness) { witness->rand(); }
    void push_back(Witness witness) {
        uint32_t column_count = 1u;
        for (auto& randomness : witness->rand()) {
            randomness->col = global_column_;
            randomness->col_count = column_count++;
            append(std::move(randomness));
        }

        assert(column_counts_.size() == global_column_);
        column_counts_.push_back(column_count > 1u ? column_count : 0u);
        ++global_column_;
    }

    /** Adds an instance term to the ordinary stream at affine column zero. */
    void push_back(value_type entry) {
        entry->col = 0u;
        entry->col_count = constant_column_count_++;
        column_counts_[0] = constant_column_count_;
        append(std::move(entry));
    }

    std::optional<row_type> pop_row() {
        if (ready_rows_.empty()) {
            return std::nullopt;
        }

        auto row = std::move(ready_rows_.front());
        ready_rows_.pop_front();
        return row;
    }

    std::optional<row_type> flush_row() {
        if (auto row = pop_row()) {
            return row;
        }
        if (partial_row_.empty()) {
            return std::nullopt;
        }

        auto row = std::move(partial_row_);
        partial_row_.clear();
        return row;
    }

    uint32_t entry_count() const noexcept { return entry_count_; }

    const auto& column_counts() const noexcept { return column_counts_; }

private:
    void append(value_type entry) {
        partial_row_.push_back(std::move(entry));
        ++entry_count_;
        if (partial_row_.size() == row_size_) {
            ready_rows_.push_back(std::move(partial_row_));
            partial_row_.clear();
            // Moving a full row transfers its allocation to ready_rows_.
            partial_row_.reserve(row_size_);
        }
    }

private:
    const uint32_t row_size_;
    uint32_t global_column_;
    uint32_t constant_column_count_;
    uint32_t entry_count_;

    row_type partial_row_;
    std::deque<row_type> ready_rows_;
    std::vector<uint32_t> column_counts_;
};

} // namespace ligero::core::preprocessing
