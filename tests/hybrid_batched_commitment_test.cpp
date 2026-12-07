#include <ligetron/core/hybrid/detail/batched_commitment.hpp>
#include <ligetron/core/hybrid/detail/column_encoding.hpp>
#include <ligetron/core/hybrid/detail/stage2.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

#include <array>
#include <filesystem>
#include <iostream>
#include <memory>
#include <random>
#include <span>
#include <stdexcept>
#include <vector>

namespace h = ligero::core::hybrid;
namespace p = ligero::core::preprocessing;
using Field = ligero::ff::bn254fr;
using buffer = ligero::webgpu::buffer_view;
using cache_type = h::detail::encoded_rows;

namespace {
constexpr uint32_t k = 1024, n = 4 * k, l = k - 192;
constexpr size_t limbs = 4;
using words = std::vector<uint64_t>;

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename Action>
void require_rejected(Action action, const char* message) {
    try { action(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}

std::vector<words> snapshot(ligero::webgpu_context& gpu, const cache_type& cache) {
    std::vector<words> output;
    for (size_t event = 0; event < cache.layout().size(); ++event)
        for (auto row : cache.event(event)) output.push_back(gpu.copy_to_host<uint64_t>(row));
    return output;
}

Field random_field(std::mt19937_64& rng) {
    const std::array<uint64_t, limbs> random{rng(), rng(), rng(), rng()};
    mpz_class value;
    mpz_import(value.get_mpz_t(), random.size(), -1, sizeof(uint64_t), 0, 0, random.data());
    return Field(value % Field::modulus());
}

void check_commitments(ligero::webgpu_context& gpu) {
    std::vector<uint32_t> layout;
    size_t row_count = 0;
    for (size_t event = 0; event < 67; ++event) {
        layout.push_back(event % 5 == 0 ? 1 : 3);
        row_count += layout.back();
    }
    std::mt19937_64 rng(0x636f6d6d69742d72ULL);
    std::vector<words> messages(row_count, words(k * limbs));
    for (auto& row : messages) {
        for (size_t column = 0; column < k; ++column) {
            auto value = random_field(rng);
            if (column == 0) value.set_zero();
            if (column == k - 1) value = -Field{1u};
            value.export_limbs(row.begin() + column * limbs, limbs);
        }
    }
    // The reference has nonzero values in every encoding-padding position.
    // Batching must retain them, rather than re-pad or advance any PRNG.
    std::vector<h::digest> expected_digests;
    cache_type reference_cache(gpu, layout);
    std::array<buffer, 3> scratch;
    for (auto& row : scratch) row = gpu.make_codeword_buffer();
    auto linear = p::detail::encoder::builder(gpu).encode(scratch[0]).build();
    auto quadratic = p::detail::encoder::builder(gpu)
        .encode(scratch[0]).encode(scratch[1]).encode(scratch[2]).build();
    gpu.sha256_init(n);
    p::detail::chronological_witness_commitment<ligero::vm::zkp::sha256> reference;
    reference.initialize(gpu, std::span<const buffer>(scratch).first(1), scratch, expected_digests);
    size_t physical = 0;
    for (auto kind : layout) {
        for (size_t component = 0; component < kind; ++component) {
            const auto& row = messages[physical++];
            gpu.write_buffer_clear(scratch[component], row.data(), row.size());
        }
        if (kind == 1) linear.run(); else quadratic.run();
        reference_cache.append(std::span<const buffer>(scratch).first(kind));
        if (kind == 1) reference.commit_linear(); else reference.commit_quadratic();
    }
    reference.finish();
    const auto expected_rows = snapshot(gpu, reference_cache);
    for (size_t batch_rows : {1u, 3u, 4u, 63u, 64u, 65u}) {
        cache_type cache(gpu, layout);
        std::vector<h::digest> digests;
        h::detail::batched_commitment<Field> batched(gpu, digests, &cache, batch_rows);
        size_t physical = 0;
        for (auto kind : layout)
            batched.append_event(kind, [&](size_t, std::span<uint64_t> out) {
                std::copy(messages[physical].begin(), messages[physical].end(), out.begin());
                ++physical;
            });
        batched.finish();
        require(digests == expected_digests, "Batched chronological column hashes differ");
        require(snapshot(gpu, cache) == expected_rows, "Batched cached codewords or padding differ");
        require_rejected([&] { batched.finish(); }, "Repeated batch finalization accepted");
        require_rejected([&] { batched.append_event(1, [](size_t, auto) {}); },
                         "Append after batch finalization accepted");
    }
    std::vector<h::digest> no_cache_digests;
    h::detail::batched_commitment<Field> no_cache(gpu, no_cache_digests, nullptr, 64);
    physical = 0;
    for (auto kind : layout)
        no_cache.append_event(kind, [&](size_t, std::span<uint64_t> out) {
            std::copy(messages[physical].begin(), messages[physical].end(), out.begin());
            ++physical;
        });
    no_cache.finish();
    require(no_cache_digests == expected_digests, "Cache-free batched commitment differs");

    // The production column protocol skips SHA but must retain exactly the
    // same encoded rows across slab boundaries, multiple batches and reuse.
    cache_type unhashed_cache(gpu, layout, 2 * n * limbs * sizeof(uint64_t));
    for (size_t batch_rows : {3u, 64u}) {
        std::vector<h::digest> unused_digests{expected_digests.front()};
        h::detail::batched_commitment<Field> unhashed(gpu, unused_digests, &unhashed_cache, batch_rows, true);
        physical = 0;
        for (auto kind : layout)
            unhashed.append_event(kind, [&](size_t, std::span<uint64_t> out) {
                std::copy(messages[physical].begin(), messages[physical].end(), out.begin());
                ++physical;
            });
        unhashed.finish();
        require(unused_digests.empty(), "Hash-skipped encoding retained stale digests");
        require(snapshot(gpu, unhashed_cache) == expected_rows, "Hash-skipped cached codewords differ");
        unhashed_cache.reset();
    }

    // The direct coefficient path must preserve affine b[0] and use zero
    // padding, including after a reused batch buffer previously held witnesses.
    std::vector<Field> b(1 + row_count * l);
    for (auto& value : b) value = random_field(rng);
    std::vector<h::digest> coefficient_digests;
    h::proof coefficient_proof;
    cache_type coefficient_cache(gpu, layout);
    h::detail::commit_coefficients<Field>(gpu, b, layout, coefficient_digests,
                                         coefficient_proof, &coefficient_cache, 0);
    const auto coefficient_rows = snapshot(gpu, coefficient_cache);
    for (size_t batch_rows : {3u, 64u, 65u}) {
        std::vector<h::digest> digests;
        h::proof proof;
        auto cache = batch_rows == 65 ? nullptr : std::make_unique<cache_type>(gpu, layout);
        h::detail::commit_coefficients<Field>(gpu, b, layout, digests, proof, cache.get(), batch_rows);
        require(digests == coefficient_digests, "Batched Stage-2 column hashes differ");
        require(proof.instance_sum == coefficient_proof.instance_sum &&
                    proof.instance_sum == b[0].export_limbs(),
                "Batched Stage-2 affine term differs");
        if (cache) require(snapshot(gpu, *cache) == coefficient_rows,
                           "Batched Stage-2 codewords or zero padding differ");
    }
    // Exercise encode_coefficients itself, independently comparing it with
    // the original per-event encoder and chronological Stage-2 hash path.
    cache_type direct_cache(gpu, layout, 2 * n * limbs * sizeof(uint64_t));
    for (size_t batch_rows : {3u, 64u, 65u}) {
        h::detail::encode_coefficients<Field>(gpu, b, layout, direct_cache, batch_rows);
        require(snapshot(gpu, direct_cache) == coefficient_rows,
                "Direct coefficient cache differs from legacy encoding");
        direct_cache.reset();
    }
    require_rejected([&] {
        std::vector<h::digest> digests;
        h::detail::batched_commitment<Field> invalid(gpu, digests, nullptr, 0);
    }, "Zero-sized batch accepted");
}
} // namespace

int main(int argc, char** argv) {
    try {
        require(argc <= 2, "Usage: hybrid_batched_commitment_test [SHADER_DIRECTORY]");
        const auto shaders = argc == 2 ? std::filesystem::path(argv[1])
                                      : std::filesystem::path(PROJECT_ROOT_DIR) / "shader";
        namespace bn = ligero::ff::bn254;
        const auto omega_k = bn::message_root.pow_2exp(bn::message_root.order_log2() - 10);
        const auto omega_2k = bn::message_root.pow_2exp(bn::message_root.order_log2() - 11);
        const auto omega_n = bn::codeword_root.pow_2exp(bn::codeword_root.order_log2() - 12);
        ligero::webgpu_context gpu;
        gpu.webgpu_init(k, shaders);
        gpu.ntt_init(l, k, n, Field::modulus(), omega_k.data(), omega_2k.data(), omega_n.data());
        check_commitments(gpu);
        std::cout << "hybrid batched commitment differential tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
