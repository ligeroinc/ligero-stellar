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
#include <cstdint>
#include <span>

namespace ligero {
namespace ff {

template <typename Config>
concept FiniteFieldConfig = requires {
    typename Config::storage_type;
    { Config::num_bits } -> std::convertible_to<size_t>;
    { Config::num_bytes } -> std::convertible_to<size_t>;
};

template <typename P>
concept FiniteFieldPolicy =
    FiniteFieldConfig<P> && requires(typename P::storage_type& r,
                                     const typename P::storage_type& a,
                                     const typename P::storage_type& b,
                                     uint32_t k) {
        {
            P::modulus()
        } -> std::convertible_to<const typename P::storage_type&>;

        { P::set_zero(r) };
        { P::set_one(r) };

        { P::add(r, a, b) };
        { P::sub(r, a, b) };
        { P::mul(r, a, b) };
        { P::shiftl(r, a, k) };
        { P::div(r, a, b) };
        { P::neg(r, a) };
        { P::inv(r, a) };
        { P::sqr(r, a) };
        { P::powm_ui(r, a, k) };
        { P::reduce(r) };
    };

template <typename F>
concept FiniteField = requires(F& r, const F& a, const F& b, uint32_t k) {
    typename F::storage_type;

    { F::num_bytes } -> std::convertible_to<size_t>;

    { F::modulus() } -> std::convertible_to<const typename F::storage_type&>;

    { r.set_zero() };
    { r.set_one() };

    { F::add(r, a, b) };
    { F::sub(r, a, b) };
    { F::mul(r, a, b) };
    { F::shiftl(r, a, k) };
    { r.shiftl(k) };
    { F::div(r, a, b) };
    { F::neg(r, a) };
    { F::inv(r, a) };
    { F::sqr(r, a) };
    { F::powm_ui(r, a, k) };
    { r.reduce() };
};

template <typename P>
concept HasExtractBits = requires(typename P::storage_type& out,
                                  const typename P::storage_type& x,
                                  size_t offset,
                                  size_t count) {
    { P::extract_bits(out, x, offset, count) } -> std::same_as<void>;
};

template <typename P>
concept HasImportU32 =
    requires(typename P::storage_type& x, std::span<const uint32_t> limbs) {
        { P::import_u32(x, limbs) } -> std::convertible_to<size_t>;
    };

template <typename P>
concept HasImportU64 =
    requires(typename P::storage_type& x, std::span<const uint64_t> limbs) {
        { P::import_u64(x, limbs) } -> std::convertible_to<size_t>;
    };

template <typename P>
concept HasExportU32 =
    requires(const typename P::storage_type& x, std::span<uint32_t> limbs) {
        { P::export_u32(x, limbs) } -> std::convertible_to<size_t>;
    };

template <typename P>
concept HasExportU64 =
    requires(const typename P::storage_type& x, std::span<uint64_t> limbs) {
        { P::export_u64(x, limbs) } -> std::convertible_to<size_t>;
    };

template <typename F>
concept HasBarrettFactor = requires {
    {
        F::barrett_factor()
    } -> std::convertible_to<const typename F::storage_type&>;
};

template <typename F>
concept HasMontgomeryFactor = requires {
    {
        F::montgomery_factor()
    } -> std::convertible_to<const typename F::storage_type&>;
};

template <typename F>
concept HasBarrettReduction =
    requires(typename F::storage_type& r, const typename F::storage_type& a) {
        { F::barrett_reduce(r, a) };
    };

template <typename F>
concept HasMontgomeryReduction =
    requires(typename F::storage_type& r, const typename F::storage_type& a) {
        { F::mont_reduce(r, a) };
    };

template <typename F>
concept IsNTTFriendly = requires {
    { F::num_bits } -> std::convertible_to<size_t>;
    { F::modulus_2x() } -> std::convertible_to<const typename F::storage_type&>;
};

} // namespace ff
} // namespace ligero
