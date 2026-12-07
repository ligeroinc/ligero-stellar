#include <algorithm>
#include <array>
#include <filesystem>
#include <iostream>
#include <random>
#include <stdexcept>
#include <vector>

#include <wgpu.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

namespace {
void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename Action>
void require_rejected(Action action, const char* message) {
    try { action(); }
    catch (const std::invalid_argument&) { return; }
    throw std::runtime_error(message);
}

void check_shape(const std::filesystem::path& shaders, uint32_t log_k) {
    using Field = ligero::ff::bn254fr;
    namespace bn = ligero::ff::bn254;
    const uint32_t k = 1u << log_k, n = 4 * k;
    constexpr size_t limbs = 8;
    const size_t row_words = size_t(n) * limbs;
    const size_t row_bytes = row_words * sizeof(uint32_t);
    const auto omega_k = bn::message_root.pow_2exp(bn::message_root.order_log2() - log_k);
    const auto omega_2k = bn::message_root.pow_2exp(bn::message_root.order_log2() - log_k - 1);
    const auto omega_n = bn::codeword_root.pow_2exp(bn::codeword_root.order_log2() - log_k - 2);
    ligero::webgpu_context gpu;
    gpu.webgpu_init(k, shaders);
    gpu.ntt_init(k - 192, k, n, Field::modulus(),
                 omega_k.data(), omega_2k.data(), omega_n.data());
    std::mt19937_64 rng(0x726f772d6e7474ULL + log_k);
    const std::array<size_t, 7> counts{1, 2, 3, 63, 64, 65, 127};
    for (const auto count : counts) {
        // Guard rows before and after the active slice ensure that nonzero
        // binding offsets and partial batches do not modify unused capacity.
        std::vector<uint32_t> input((count + 2) * row_words, 0xdecafbad);
        for (size_t row = 0; row < count; ++row) {
            auto first = input.begin() + (row + 1) * row_words;
            std::fill_n(first, row_words, 0u);
            for (size_t column = 0; column < k; ++column) {
                const std::array<uint64_t, 4> random_words{rng(), rng(), rng(), rng()};
                mpz_class value;
                mpz_import(value.get_mpz_t(), random_words.size(), -1, sizeof(uint64_t),
                           0, 0, random_words.data());
                value %= Field::modulus();
                if (column == 0) value = 0;
                if (column == k - 1) value = Field::modulus() - 1;
                Field field(value);
                field.export_limbs(first + column * limbs, limbs);
            }
        }
        auto legacy = gpu.make_device_buffer(input.size() * sizeof(uint32_t));
        auto batched = gpu.make_device_buffer(input.size() * sizeof(uint32_t));
        gpu.write_buffer(legacy, input.data(), input.size());
        gpu.write_buffer(batched, input.data(), input.size());
        for (size_t row = 0; row < count; ++row)
            gpu.encode_ntt_device(gpu.bind_ntt(legacy.slice_bytes((row + 1) * row_bytes, row_bytes)));
        const auto active = batched.slice_bytes(row_bytes, count * row_bytes);
        gpu.encode_ntt_batch_device(gpu.bind_ntt(active), count);
        require(gpu.copy_to_host<uint32_t>(legacy) == gpu.copy_to_host<uint32_t>(batched),
                "Batched NTT differs from independent rows or modifies guard rows");
        require_rejected([&] { gpu.encode_ntt_batch_device(gpu.bind_ntt(active), 0); },
                         "Zero-row NTT batch accepted");
        require_rejected([&] { gpu.encode_ntt_batch_device(gpu.bind_ntt(active), count + 1); },
                         "Mismatched NTT batch count accepted");
        require_rejected([&] { gpu.encode_ntt_batch_device(gpu.bind_ntt(active), 65536); },
                         "Oversize NTT row dispatch accepted");
    }
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc <= 2, "Usage: hybrid_batched_ntt_test [SHADER_DIRECTORY]");
        const auto shaders = argc == 2 ? std::filesystem::path(argv[1])
                                      : std::filesystem::path(PROJECT_ROOT_DIR) / "shader";
        // Exercise the all-shared minimum, the production 30x30 shape, and a
        // larger transform with two global inverse butterfly iterations.
        for (uint32_t log_k : {9u, 10u, 11u}) check_shape(shaders, log_k);
        std::cout << "hybrid batched NTT differential tests passed (21 batches)\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
