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
#include <cassert>
#include <memory>

#include <gmp.h>
#include <gmpxx.h>
#include <openssl/aes.h>
#include <openssl/evp.h>

namespace ligero {
namespace drbg {

struct aes_ctr_backend {
    constexpr static size_t key_size = 32;
    constexpr static size_t block_size = AES_BLOCK_SIZE;

    constexpr static size_t buffer_bytes = 16384; // 16KB cache
    constexpr static size_t buffer_size = buffer_bytes / sizeof(uint64_t);

    struct deleter {
        void operator()(EVP_CIPHER_CTX *ctx) { EVP_CIPHER_CTX_free(ctx); }
    };

    aes_ctr_backend()
        : data_{}, buffer_{}, ctx_(EVP_CIPHER_CTX_new()), offset_(buffer_size),
          initialized_(false) {
        if (!ctx_)
            throw std::runtime_error("Failed to allocate AES context");
    }

    aes_ctr_backend(std::array<unsigned char, key_size> key,
                    std::array<unsigned char, block_size> iv = {})
        : aes_ctr_backend() {
        init(key, iv);
    }

    aes_ctr_backend(const aes_ctr_backend&) = delete;
    aes_ctr_backend& operator=(const aes_ctr_backend&) = delete;

    aes_ctr_backend(aes_ctr_backend&&) = default;
    aes_ctr_backend& operator=(aes_ctr_backend&&) = default;

    void init(std::array<unsigned char, key_size> key,
              std::array<unsigned char, block_size> iv) {
        if (1 != EVP_EncryptInit_ex(ctx_.get(),
                                    EVP_aes_256_ctr(),
                                    nullptr,
                                    key.data(),
                                    iv.data())) {
            throw std::runtime_error("Cannot initialize AES-CTR context");
        }

        initialized_ = true;
        fill_buf(); // prefill so first operator() call can proceed
    }

    // Refill the entire buffer with fresh keystream
    void fill_buf() {
        if (!initialized_)
            throw std::runtime_error("Uninitialized aes_ctr_engine");

        int out_len = 0;
        if (1 != EVP_EncryptUpdate(ctx_.get(),
                                   reinterpret_cast<unsigned char *>(buffer_),
                                   &out_len,
                                   reinterpret_cast<unsigned char *>(data_),
                                   static_cast<int>(buffer_bytes))) {
            throw std::runtime_error("AES-CTR fill_buf failed");
        }

        if (static_cast<size_t>(out_len) != buffer_bytes) {
            throw std::runtime_error("Unexpected keystream length");
        }

        offset_ = 0;
    }

    template <typename T, size_t num_elements>
    std::array<T, num_elements> next() {
        constexpr size_t total_bytes_needed = num_elements * sizeof(T);

        if (total_bytes_needed == 0 ||
            (total_bytes_needed % sizeof(uint64_t) != 0)) {
            throw std::invalid_argument(
                "Total bytes requested (num_elements * sizeof(T)) "
                "must be a nonzero multiple of 8");
        }

        if (total_bytes_needed > buffer_bytes) {
            throw std::out_of_range("Requested bytes exceed buffer capacity");
        }

        // Check if we need to refill the buffer.
        constexpr size_t num_u64 = total_bytes_needed / sizeof(uint64_t);
        if (offset_ + num_u64 > buffer_size) {
            fill_buf();
        }

        std::array<T, num_elements> result;
        std::memcpy(result.data(), buffer_ + offset_, total_bytes_needed);

        offset_ += num_u64;
        return result;
    }

private:
    alignas(block_size) uint64_t data_[buffer_size];
    alignas(block_size) uint64_t buffer_[buffer_size];
    std::unique_ptr<EVP_CIPHER_CTX, deleter> ctx_;
    size_t offset_ = 0;
    bool initialized_ = false;
};

} // namespace drbg
} // namespace ligero
