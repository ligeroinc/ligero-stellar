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

#include <cassert>
#include <concepts>
#include <iostream>
#include <iterator>
#include <type_traits>

#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>

namespace ligero {
namespace ff {

template <FiniteFieldPolicy Policy>
struct field_element {
    using storage_type = typename Policy::storage_type;

    static constexpr size_t num_bits  = Policy::num_bits;
    static constexpr size_t num_bytes = Policy::num_bytes;

    field_element()
        requires std::default_initializable<storage_type>
    = default;

    explicit field_element(storage_type v, bool reduce_modulus = true)
        : data_(std::move(v)) {
        if (reduce_modulus)
            reduce();
    }

    template <std::integral I>
        requires std::constructible_from<storage_type, I>
    explicit field_element(I i) : data_(i) {}

    explicit field_element(const char *str)
        requires std::constructible_from<storage_type, const char *>
        : data_(str) {}

    field_element& operator=(storage_type v) {
        data_ = std::move(v);
        return *this;
    }

    template <std::integral I>
        requires std::is_assignable_v<storage_type&, I>
    field_element& operator=(I i) {
        data_ = i;
        reduce();
        return *this;
    }

    template <std::integral I>
        requires(!std::is_assignable_v<storage_type&, I> &&
                 HasImportU32<Policy>)
    field_element& operator=(I i) {
        static_assert(sizeof(I) % sizeof(uint32_t) == 0);

        bool is_negative = false;
        if constexpr (std::is_signed_v<I>) {
            if (i < I(0)) {
                is_negative = true;
                i           = std::abs(i);
            }
        }

        constexpr size_t num_limbs = sizeof(I) / sizeof(uint32_t);
        auto array = std::bit_cast<std::array<uint32_t, num_limbs>>(i);
        Policy::import_u32(data_, {array.data(), num_limbs});

        reduce();

        if (is_negative) {
            Policy::neg(data_, data_);
        }

        return *this;
    }

    template <std::unsigned_integral I, size_t num_elements>
    field_element& operator=(std::array<I, num_elements> arr) {
        static_assert(sizeof(I) % sizeof(uint32_t) == 0);

        constexpr size_t num_limbs =
            (sizeof(I) * num_elements) / sizeof(uint32_t);
        auto array = std::bit_cast<std::array<uint32_t, num_limbs>>(arr);
        Policy::import_u32(data_, {array.data(), num_limbs});

        reduce();
        return *this;
    }

    field_element& operator=(const char *str)
        requires std::is_assignable_v<storage_type&, const char *>
    {
        data_ = str;
        reduce();
        return *this;
    }

    template <std::integral V>
    bool operator==(V v) const noexcept { return data_ == v; }
    
    bool operator==(const field_element&) const noexcept = default;

    storage_type& data() { return data_; }
    const storage_type& data() const { return data_; }

    void extract_bits(field_element& out, size_t offset, size_t count = 1) const
        requires HasExtractBits<Policy>
    {
        Policy::extract_bits(out.data_, data_, offset, count);
    }

    void import_limbs(std::span<const uint32_t> limbs)
        requires HasImportU32<Policy>
    {
        Policy::import_u32(data_, limbs);
    }

    void import_limbs(std::span<const uint64_t> limbs)
        requires HasImportU64<Policy>
    {
        Policy::import_u64(data_, limbs);
    }

    template <typename Iter>
    void import_limbs(Iter begin, Iter end) {
        using value_type = typename std::iterator_traits<Iter>::value_type;
        if constexpr (std::is_same_v<value_type, uint32_t>) {
            Policy::import_u32(data_, {begin, end});
        } else if constexpr (std::is_same_v<value_type, uint64_t>) {
            Policy::import_u64(data_, {begin, end});
        } else {
            static_assert(false,
                          "Invalid iterator type, expect uint32_t or uint64_t");
        }
    }

    size_t export_limbs(std::span<uint32_t> limbs) const
        requires HasExportU32<Policy>
    {
        return Policy::export_u32(data_, limbs);
    }

    size_t export_limbs(std::span<uint64_t> limbs) const
        requires HasExportU64<Policy>
    {
        return Policy::export_u64(data_, limbs);
    }

    template <typename Iter>
    size_t export_limbs(Iter begin, Iter end) const {
        if constexpr (std::is_same_v<
                          typename std::iterator_traits<Iter>::value_type,
                          uint32_t>) {
            return Policy::export_u32(data_, {begin, end});
        } else {
            return Policy::export_u64(data_, {begin, end});
        }
    }

    template <typename Iter>
    size_t export_limbs(Iter begin, size_t n) const {
        return export_limbs(begin, begin + n);
    }

    std::array<uint32_t, field_traits<Policy>::num_u32_limbs>
    export_limbs() const {
        std::array<uint32_t, field_traits<Policy>::num_u32_limbs> storage{};
        Policy::export_u32(data_, storage);
        return storage;
    }

    void set_zero() { Policy::set_zero(data_); }
    void set_one() { Policy::set_one(data_); }

    static const storage_type& modulus() { return Policy::modulus(); }

    static void
    add(field_element& out, const field_element& x, const field_element& y) {
        Policy::add(out.data_, x.data_, y.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void
    sub(field_element& out, const field_element& x, const field_element& y) {
        Policy::sub(out.data_, x.data_, y.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void
    mul(field_element& out, const field_element& x, const field_element& y) {
        Policy::mul(out.data_, x.data_, y.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void shiftl(field_element& out, const field_element& x, uint32_t k) {
        Policy::shiftl(out.data_, x.data_, k);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void
    div(field_element& out, const field_element& x, const field_element& y) {
        Policy::div(out.data_, x.data_, y.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void neg(field_element& out, const field_element& x) {
        Policy::neg(out.data_, x.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void inv(field_element& out, const field_element& x) {
        Policy::inv(out.data_, x.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void sqr(field_element& out, const field_element& x) {
        Policy::sqr(out.data_, x.data_);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    static void
    powm_ui(field_element& out, const field_element& base, uint32_t exp) {
        Policy::powm_ui(out.data_, base.data_, exp);
        assert(out.data_ >= 0 && out.data_ < modulus());
    }

    void reduce() {
        Policy::reduce(data_);
        assert(data_ >= 0 && data_ < modulus());
    }

    void shiftl(uint32_t k) { shiftl(*this, *this, k); }

    void barrett_reduce()
        requires HasBarrettFactor<Policy>
    {
        Policy::barrett_reduce(data_);
    }

    void to_montgomery()
        requires HasMontgomeryFactor<Policy>
    {
        Policy::to_montgomery(data_);
    }

    void from_montgomery()
        requires HasMontgomeryFactor<Policy>
    {
        Policy::from_montgomery(data_);
    }

    void montgomery_mul(field_element& out,
                        const field_element& x,
                        const field_element& y)
        requires HasMontgomeryFactor<Policy>
    {
        Policy::montgomery_mul(out.data_, x.data_, y.data_);
    }

    field_element& operator+=(const field_element& other) {
        Policy::add(data_, data_, other.data_);
        return *this;
    }

    field_element& operator*=(const field_element& other) {
        Policy::mul(data_, data_, other.data_);
        return *this;
    }

private:
    storage_type data_;
};

template <FiniteFieldPolicy P>
std::ostream& operator<<(std::ostream& os, const field_element<P>& f)
    requires requires(std::ostream& os, const typename P::storage_type& s) {
        os << s;
    }
{
    return os << f.data();
}

template <typename P>
field_element<P> operator+(const field_element<P>& x,
                           const field_element<P>& y) {
    field_element<P> out;
    field_element<P>::add(out, x, y);
    return out;
}

template <typename P>
field_element<P> operator-(const field_element<P>& x,
                           const field_element<P>& y) {
    field_element<P> out;
    field_element<P>::sub(out, x, y);
    return out;
}

template <typename P>
field_element<P> operator*(const field_element<P>& x,
                           const field_element<P>& y) {
    field_element<P> out;
    field_element<P>::mul(out, x, y);
    return out;
}

template <typename P>
field_element<P> operator/(const field_element<P>& x,
                           const field_element<P>& y) {
    field_element<P> out;
    field_element<P>::div(out, x, y);
    return out;
}

template <typename P>
field_element<P> operator-(const field_element<P>& x) {
    field_element<P> out;
    field_element<P>::neg(out, x);
    return out;
}

} // namespace ff
} // namespace ligero
