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

#include <concepts>
#include <memory>
#include <string>
#include <utility>

#include <ligetron/core/wire.hpp>
#include <ligetron/util/resource_ptr.hpp>

namespace ligero::core {

struct managed_wire {
    using storage_type = std::shared_ptr<wire>;

    managed_wire() = default;
    explicit managed_wire(storage_type);
    explicit managed_wire(util::resource_ptr<wire>);

    template <typename Wire, typename Deleter>
        requires std::derived_from<Wire, wire>
    explicit managed_wire(std::unique_ptr<Wire, Deleter> ptr)
        : data_(std::move(ptr)) {}

    managed_wire(const managed_wire&)            = default;
    managed_wire& operator=(const managed_wire&) = default;

    managed_wire(managed_wire&&)            = default;
    managed_wire& operator=(managed_wire&&) = default;

    wire *get() const noexcept;
    void destroy();

    wire_family type() const noexcept;

    void set_u32(uint32_t);
    void set_u64(uint64_t);

    uint32_t get_u32() const;
    uint64_t get_u64() const;

    std::string to_string() const;

    explicit operator bool() const noexcept;

    const storage_type& data() const noexcept;
    storage_type& data() noexcept;

private:
    storage_type data_;
};

} // namespace ligero::core
