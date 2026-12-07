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

#include <algorithm>
#include <cstddef>
#include <concepts>
#include <cstdint>
#include <limits>
#include <span>
#include <type_traits>
#include <vector>

#include <gmp.h>
#include <gmpxx.h>

/// @file mpz_get.hpp
/// @brief Platform-safe extraction of fixed-width integers from GMP values

namespace ligero {

namespace detail {

template <typename Word>
concept MpzLimb = std::unsigned_integral<Word> &&
                  !std::same_as<std::remove_cv_t<Word>, bool>;

template <MpzLimb Word, size_t Extent>
size_t mpz_export_limbs_fallback(mpz_srcptr value,
                                 std::span<Word, Extent> output,
                                 size_t required) {
    if (output.empty()) {
        return 0;
    }

    size_t written = 0;
    if (output.size() >= required) {
        mpz_export(output.data(),
                   &written,
                   -1,
                   sizeof(Word),
                   0,
                   0,
                   value);
        return written;
    }

    std::vector<Word> temporary(required);
    mpz_export(temporary.data(),
               &written,
               -1,
               sizeof(Word),
               0,
               0,
               value);
    std::ranges::copy_n(temporary.begin(), output.size(), output.begin());
    return output.size();
}

} // namespace detail

/**
 * Export the absolute value of an MPZ as least-significant numeric words.
 *
 * The output is bounded by the supplied span. If the value needs more words,
 * its low words are written and the return value is output.size(). Unwritten
 * words are left unchanged.
 *
 * GMP stores least-significant limbs first. When the GMP limb width and the
 * requested word width divide evenly, the words can be copied, split, or
 * packed through GMP's public read-only limb API. This covers 64-bit native
 * GMP and 32-bit WebAssembly GMP for both uint32_t and uint64_t output. Odd
 * limb layouts retain a bounded mpz_export fallback.
 */
template <detail::MpzLimb Word, size_t Extent>
size_t mpz_export_limbs(mpz_srcptr value, std::span<Word, Extent> output) {
    if (mpz_sgn(value) == 0 || output.empty()) {
        return 0;
    }

    constexpr size_t word_bits = std::numeric_limits<Word>::digits;

#if __GNU_MP_VERSION >= 6
    constexpr size_t gmp_bits = GMP_NUMB_BITS;
    const mp_limb_t* source = mpz_limbs_read(value);
    const size_t source_size = mpz_size(value);

    if constexpr (gmp_bits % word_bits == 0) {
        constexpr size_t words_per_limb = gmp_bits / word_bits;
        size_t required;
        if constexpr (gmp_bits == word_bits) {
            required = source_size;
        } else {
            required =
                (mpz_sizeinbase(value, 2) + word_bits - 1) / word_bits;
        }
        const size_t written = std::min(required, output.size());
        for (size_t i = 0; i < written; ++i) {
            const size_t shift = (i % words_per_limb) * word_bits;
            output[i] = static_cast<Word>(source[i / words_per_limb] >> shift);
        }
        return written;
    } else if constexpr (word_bits % gmp_bits == 0) {
        constexpr size_t limbs_per_word = word_bits / gmp_bits;
        const size_t required =
            (source_size + limbs_per_word - 1) / limbs_per_word;
        const size_t written = std::min(required, output.size());
        for (size_t i = 0; i < written; ++i) {
            Word word = 0;
            for (size_t j = 0; j < limbs_per_word; ++j) {
                const size_t source_index = i * limbs_per_word + j;
                if (source_index == source_size) {
                    break;
                }
                word |= static_cast<Word>(source[source_index]) << (j * gmp_bits);
            }
            output[i] = word;
        }
        return written;
    }
#endif

    const size_t required =
        (mpz_sizeinbase(value, 2) + word_bits - 1) / word_bits;
    return detail::mpz_export_limbs_fallback(value, output, required);
}

template <detail::MpzLimb Word, size_t Extent>
size_t mpz_export_limbs(const mpz_class& value,
                        std::span<Word, Extent> output) {
    return mpz_export_limbs(value.get_mpz_t(), output);
}

/// Safely extract a uint64_t from an mpz_class
///
/// Unlike mpz_get_ui() which returns unsigned long (platform-dependent size),
/// this function always returns a full 64-bit value regardless of platform.
///
/// @param val The GMP integer to convert
/// @return uint64_t The value as a 64-bit unsigned integer (lower 64 bits if larger)
inline uint64_t mpz_get_u64(const mpz_class& val) {
    uint64_t result = 0;
    mpz_export_limbs(val, std::span{&result, 1u});
    return result;
}

/// Safely extract a uint64_t from an mpz_t
///
/// This is the C API variant for use with raw mpz_t types.
///
/// @param val The GMP integer to convert
/// @return uint64_t The value as a 64-bit unsigned integer (lower 64 bits if larger)
inline uint64_t mpz_get_u64(const mpz_t val) {
    uint64_t result = 0;
    mpz_export_limbs(val, std::span{&result, 1u});
    return result;
}

/// Extract a uint32_t from an mpz_class
///
/// This uses the same bounded limb extraction as mpz_get_u64().
///
/// @param val The GMP integer to convert
/// @return The value as a 32-bit unsigned integer (lower 32 bits if larger)
inline uint32_t mpz_get_u32(const mpz_class& val) {
    uint32_t result = 0;
    mpz_export_limbs(val, std::span{&result, 1u});
    return result;
}

} // namespace ligero
