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

#include <array>
#include <cstddef>
#include <format>

#include <ligetron/core/wire.hpp>
#include <ligetron/util/resource_ptr.hpp>

namespace ligero {
namespace core {

template <typename T, typename Pointer = util::resource_ptr<T>>
struct relation_member;

template <typename Wire, typename Pointer = util::resource_ptr<Wire>>
struct quadratic_relation {
    using pointer = Pointer;

    quadratic_relation() : rel_{nullptr, nullptr, nullptr} {}
    quadratic_relation(pointer a, pointer b, pointer c)
        : rel_{std::move(a), std::move(b), std::move(c)} {}

    bool is_ready() const noexcept {
        return std::all_of(rel_.cbegin(), rel_.cend(), [](const pointer& s) {
            return s != nullptr;
        });
    }

    void reset() { rel_ = {nullptr, nullptr, nullptr}; }

    pointer& operator[](size_t pos) {
        if (pos >= 3) {
            throw std::out_of_range(std::format(
                "{} is not a valid index for quadratic relation", pos));
        }
        return rel_[pos];
    }

    const pointer& operator[](size_t pos) const {
        if (pos >= 3) {
            throw std::out_of_range(std::format(
                "{} is not a valid index for quadratic relation", pos));
        }
        return rel_[pos];
    }

private:
    std::array<pointer, 3> rel_;
};

template <typename Wire, typename Pointer>
struct relation_member {
    using pointer = Pointer;
    using relation_type = quadratic_relation<Wire, pointer>;

    relation_member() : rel_(nullptr), pos_(-1) {}

    bool is_enrolled() const noexcept { return rel_; }

    void reset() {
        rel_ = nullptr;
        pos_ = -1;
    }

    void enroll(relation_type *r, size_t offset) {
        rel_ = r;
        pos_ = offset;
    }

    relation_type *mark_ready(pointer p) {
        if (!is_enrolled()) {
            throw std::logic_error("Quadratic relation is invalid");
            return nullptr;
        }

        (*rel_)[pos_] = std::move(p);
        if (rel_->is_ready()) {
            return rel_;
        } else {
            return nullptr;
        }
    }

private:
    relation_type *rel_;
    size_t pos_;
};

// struct quadratic_relation {
//     quadratic_relation();
//     quadratic_relation(util::resource_ptr<wire>,
//                        util::resource_ptr<wire>,
//                        util::resource_ptr<wire>);

//     util::resource_ptr<wire>& operator[](size_t);
//     const util::resource_ptr<wire>& operator[](size_t) const;

//     void reset() noexcept;
//     bool is_ready() const noexcept;
//     bool mark_ready(size_t, util::resource_ptr<wire>);
//     relation_member make_member(size_t pos);

// private:
//     std::array<util::resource_ptr<wire>, 3> slots_;
// };

// struct relation_member {
//     relation_member();
//     relation_member(quadratic_relation *r, size_t pos);
//     ~relation_member();

//     void reset() noexcept;
//     void enroll(quadratic_relation *r, size_t pos) noexcept;
//     quadratic_relation *relation() noexcept;
//     bool mark_ready(util::resource_ptr<wire>);

// private:
//     quadratic_relation *rel_;
//     size_t pos_;
// };

// template <typename Field, typename Randomness>
// struct witness;

// template <typename Witness>
// struct quadratic_relation {
//     using witness_type = Witness;

//     quadratic_relation();
//     quadratic_relation(witness_type*, witness_type*, witness_type*);

//     auto& operator[](size_t pos) noexcept;
//     const auto& operator[](size_t pos) const noexcept;

//     void reset();
//     bool is_ready() const noexcept;
//     bool mark_ready(size_t pos) noexcept;

// private:
//     std::array<witness_type*, 3> wit_;
//     std::array<bool, 3> ready_;
// };

// template <typename Witness>
// quadratic_relation<Witness>::quadratic_relation()
//     : quadratic_relation(nullptr, nullptr, nullptr) { }

// template <typename Witness>
// quadratic_relation<Witness>::quadratic_relation(Witness *a, Witness *b,
// Witness *c)
//     : wit_{a, b, c}, ready_{false, false, false} { }

//     quadratic_relation()
//         : witnesses_{ nullptr, nullptr, nullptr},
//           ready_{ false, false, false }
//         { }

//     void reset() {
//         for (int i = 0; i < 3; i++) {
//             witnesses_[i] = nullptr;
//             ready_[i] = false;
//         }
//     }

//     bool is_ready() const {
//         return ready_[0] && ready_[1] && ready_[2];
//     }

//     bool mark_ready(int offset) {
//         assert(offset >= 0 && offset < 3);
//         ready_[offset] = true;
//         return is_ready();
//     }

//     witness* get_witnesses(size_t i) { return witnesses_[i]; }
//     void set_witness(witness* wit, int offset) {
//         witnesses_[offset] = wit;
//     }

// private:
//     witness *witnesses_[3];
//     bool ready_[3];
// };

// struct quadratic_relation_ref {
//     quadratic_relation *relation;
//     size_t offset;
// };

} // namespace core
} // namespace ligero
