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

#include <ligetron/util/resource_ptr.hpp>

namespace ligero {
namespace core {

enum class wire_family {
    Instance,
    Witness,
};

struct wire {
    virtual ~wire() = default;

    virtual wire_family type() const noexcept = 0;

    virtual void set_u32(uint32_t) = 0;
    virtual void set_u64(uint64_t) = 0;

    virtual uint32_t get_u32() const = 0;
    virtual uint64_t get_u64() const = 0;

    virtual std::string to_string() const = 0;
};

/**
 * @brief Calculates the resulting wire_family from an operation on two wires.
 *
 * This function implements a logical OR rule to determine the family of
 * the operation's result. 'Witness' is treated as 'true' (or "tainting")
 * and 'Instance' is treated as 'false'.
 *
 * The logic is:
 * - Instance OR Instance = Instance
 * - Instance OR Witness = Witness
 * - Witness OR Instance = Witness
 * - Witness OR Witness = Witness
 *
 * @param a The family of the first wire.
 * @param b The second wire_family.
 * @return The resulting wire_family. If either input is Witness,
 * returns Witness. Otherwise, returns Instance.
 */
wire_family common_family_of(wire_family a, wire_family b);

} // namespace core
} // namespace ligero
