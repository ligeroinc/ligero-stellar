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

#include <algorithm>
#include <concepts>
#include <cstdint>
#include <span>
#include <type_traits>

#include <gmp.h>
#include <gmpxx.h>

#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>
#include <util/mpz_get.hpp>
#include <util/log.hpp>

#include <iostream>

namespace ligero {
namespace ff {

template <typename Derived>
struct prime_field_gmp {
    using storage_type = mpz_class;
    using Self         = prime_field_gmp<Derived>;

    static constexpr size_t num_bits  = Derived::num_bits;
    static constexpr size_t num_bytes = Derived::num_bytes;

    virtual ~prime_field_gmp() = default;

    static void set_zero(storage_type& x) { x = 0u; }
    static void set_one(storage_type& x) { x = 1u; }

    static void
    add(storage_type& out, const storage_type& x, const storage_type& y) {
        out = x + y;
        if (out >= Derived::modulus())
            out -= Derived::modulus();
    }

    static void
    sub(storage_type& out, const storage_type& x, const storage_type& y) {
        out = x - y;
        if (out < 0)
            out += Derived::modulus();
    }

    static void
    mul(storage_type& out, const storage_type& x, const storage_type& y) {
        out = x * y;
        if constexpr (HasBarrettFactor<Derived>) {
            barrett_reduce(out);
        } else {
            mpz_mod(out.get_mpz_t(),
                    out.get_mpz_t(),
                    Derived::modulus().get_mpz_t());
        }
    }

    static void shiftl(storage_type& out, const storage_type& x, uint32_t k) {
        out = x << k;
        reduce(out);
    }

    static void
    div(storage_type& out, const storage_type& x, const storage_type& y) {
        static thread_local storage_type tmp;
        inv(tmp, y);
        mul(out, x, tmp);
    }

    static void neg(storage_type& out, const storage_type& x) {
        out = x == 0 ? x : Derived::modulus() - x;
    }

    static void inv(storage_type& out, const storage_type& x) {
        mpz_invert(
            out.get_mpz_t(), x.get_mpz_t(), Derived::modulus().get_mpz_t());
    }

    static void sqr(storage_type& out, const storage_type& x) {
        mul(out, x, x);
    }

    static void
    powm_ui(storage_type& out, const storage_type& base, uint32_t exp) {
        mpz_powm_ui(out.get_mpz_t(),
                    base.get_mpz_t(),
                    exp,
                    Derived::modulus().get_mpz_t());
    }

    static void reduce(storage_type& x) {
        mpz_mod(x.get_mpz_t(), x.get_mpz_t(), Derived::modulus().get_mpz_t());
    }

    static void barrett_reduce(storage_type& x)
        requires HasBarrettFactor<Derived>
    {
        x = x - ((x * Derived::barrett_factor()) >> (2 * Derived::num_bits)) *
                    Derived::modulus();
        if (x >= Derived::modulus())
            x -= Derived::modulus();
    }

    static void to_montgomery(storage_type& out)
        requires HasMontgomeryFactor<Derived>
    {
        out <<= field_traits<Self>::num_rounded_bits;
        reduce(out);
    }

    static void from_montgomery(storage_type& out)
        requires HasMontgomeryFactor<Derived>
    {
        montgomery_mul(out, out, 1);
    }

    static void montgomery_mul(storage_type& out,
                               const storage_type& x,
                               const storage_type& y)
        requires HasMontgomeryFactor<Derived>
    {
        static thread_local storage_type tmp, U;

        U = x * y;
        // out = U mod 2^beta (low part)
        mpz_fdiv_r_2exp(tmp.get_mpz_t(),
                        U.get_mpz_t(),
                        field_traits<Self>::num_rounded_bits);

        // Q = U.low * J mod 2^beta
        tmp *= Derived::montgomery_factor();
        mpz_fdiv_r_2exp(tmp.get_mpz_t(),
                        tmp.get_mpz_t(),
                        field_traits<Self>::num_rounded_bits);

        // H = Q * p / 2^beta
        tmp *= Derived::modulus();
        out = (U >> field_traits<Self>::num_rounded_bits) -
              (tmp >> field_traits<Self>::num_rounded_bits);

        // out = U.high - H, in [-p, p) range
        if (out < 0)
            out += Derived::modulus();
    }

    static void extract_bits(storage_type& out,
                             const storage_type& x,
                             size_t offset,
                             size_t count) {
        if (count == 0) {
            out = 0;
            return;
        }

        static thread_local storage_type tmp;

        tmp = x >> offset;
        mpz_fdiv_r_2exp(out.get_mpz_t(), tmp.get_mpz_t(), count);
    }

    static size_t import_u32(storage_type& x, std::span<const uint32_t> limbs) {
        size_t count =
            std::min(limbs.size(), field_traits<Self>::num_u32_limbs);
        mpz_import(x.get_mpz_t(),
                   count,
                   -1, // least significant byte first
                   sizeof(uint32_t),
                   -1, // least significant bit first
                   0,  // skip 0
                   limbs.data());

        // Reduce to the field
        mpz_fdiv_r_2exp(x.get_mpz_t(), x.get_mpz_t(), Derived::num_bits);
        if (x >= Derived::modulus()) {
            x -= Derived::modulus();
        }
        return count;
    }

    static size_t import_u64(storage_type& x, std::span<const uint64_t> limbs) {
        size_t count =
            std::min(limbs.size(), field_traits<Self>::num_u64_limbs);
        mpz_import(x.get_mpz_t(),
                   count,
                   -1, // least significant byte first
                   sizeof(uint64_t),
                   -1, // least significant bit first
                   0,  // skip 0
                   limbs.data());

        // Reduce to the field
        mpz_fdiv_r_2exp(x.get_mpz_t(), x.get_mpz_t(), Derived::num_bits);
        if (x >= Derived::modulus()) {
            x -= Derived::modulus();
        }
        return count;
    }

    static size_t export_u32(const storage_type& x, std::span<uint32_t> limbs) {
        size_t written;
        if (limbs.size() < field_traits<Self>::num_u32_limbs) {
            LIGERO_LOG_WARNING << std::format(
                "exporting a field of {} byte into {} byte span, "
                "result will be truncated",
                field_traits<Self>::num_u32_limbs * sizeof(uint32_t),
                limbs.size() * sizeof(uint32_t));

            uint32_t tmp[field_traits<Self>::num_u32_limbs]{};
            ligero::mpz_export_limbs(x, std::span{tmp});
            std::copy_n(tmp, limbs.size(), limbs.data());
            written = limbs.size();
        } else {
            written = ligero::mpz_export_limbs(x, limbs);
        }
        return written;
    }

    static size_t export_u64(const storage_type& x, std::span<uint64_t> limbs) {
        size_t written;
        if (limbs.size() < field_traits<Self>::num_u64_limbs) {
            LIGERO_LOG_WARNING << std::format(
                "exporting a field of {} byte into {} byte span, "
                "result will be truncated",
                field_traits<Self>::num_u64_limbs * sizeof(uint64_t),
                limbs.size() * sizeof(uint64_t));

            uint64_t tmp[field_traits<Self>::num_u64_limbs]{};
            ligero::mpz_export_limbs(x, std::span{tmp});
            std::copy_n(tmp, limbs.size(), limbs.data());
            written = limbs.size();
        } else {
            written = ligero::mpz_export_limbs(x, limbs);
        }
        return written;
    }
};

} // namespace ff
} // namespace ligero
