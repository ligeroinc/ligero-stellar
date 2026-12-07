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

#include <vector>

#include <ligetron/core/managed_wire.hpp>
#include <ligetron/util/resource_ptr.hpp>

namespace ligero::core {

struct unpacked_wire {
    unpacked_wire(wire_family = wire_family::Witness);
    unpacked_wire(std::vector<managed_wire> bits);
    ~unpacked_wire();

    unpacked_wire(const unpacked_wire&)            = default;
    unpacked_wire& operator=(const unpacked_wire&) = default;

    unpacked_wire(unpacked_wire&&)            = default;
    unpacked_wire& operator=(unpacked_wire&&) = default;

    wire_family type() const noexcept;
    size_t size() const noexcept;

    const managed_wire& operator[](size_t i) const;
    managed_wire& operator[](size_t i);

    const std::vector<managed_wire>& data() const noexcept;
    std::vector<managed_wire>& data() noexcept;

    void destroy();

    void push_msb(const managed_wire& w, size_t count = 1);
    void push_lsb(const managed_wire& w, size_t count = 1);

    void pop_lsb(size_t n = 1);
    void pop_msb(size_t n = 1);

private:
    wire_family type_;
    std::vector<managed_wire> bits_;
};

} // namespace ligero::core
