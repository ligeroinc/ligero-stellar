#include <ligetron/core/hybrid/detail/fused_tests.hpp>
#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

#include <array>
#include <filesystem>
#include <iostream>
#include <random>
#include <span>
#include <stdexcept>
#include <vector>

namespace h = ligero::core::hybrid;
using Field = ligero::ff::bn254fr;
using GPU = ligero::webgpu_context;
using Buffer = ligero::webgpu::buffer_view;
using Cache = h::detail::encoded_rows;

static void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
static bool equal(const h::proof& a, const h::proof& b) {
    return a.code1 == b.code1 && a.code2 == b.code2 && a.linear == b.linear &&
           a.quadratic == b.quadratic && a.fingerprint == b.fingerprint;
}
template <typename Action>
static void rejected(Action action) {
    try { action(); } catch (const std::exception&) { return; }
    throw std::runtime_error("Invalid fused-test input accepted");
}
static void reference(GPU& gpu, const h::challenges<Field>& rnd, const Cache& values,
                      const Cache& coeff, h::proof& sink, bool factor) {
    std::array<Buffer, 6> scratch;
    for (auto& row : scratch) row = gpu.make_codeword_buffer();
    h::detail::derived_rows<Field> tests(gpu, rnd,
        std::span<const Buffer>(scratch).first(3), std::span<const Buffer>(scratch).last(3), factor);
    for (size_t event = 0; event < values.layout().size(); ++event) {
        auto v = values.event(event), c = coeff.event(event);
        std::array<Buffer, 6> source, target;
        for (size_t i = 0; i < v.size(); ++i) {
            source[i] = v[i]; target[i] = scratch[i];
            source[v.size() + i] = c[i]; target[v.size() + i] = scratch[3 + i];
        }
        h::detail::copy_encoded_rows(gpu, std::span<const Buffer>(source).first(2 * v.size()),
                                     std::span<const Buffer>(target).first(2 * v.size()));
        if (v.size() == 1) tests.linear(); else tests.quadratic();
    }
    tests.copy_to(sink);
    h::proof repeat;
    tests.copy_to(repeat);
    require(equal(sink, repeat), "Repeated fingerprint finalization changed responses");
    rejected([&] { tests.linear(); });
}
static void fill(GPU& gpu, Cache& cache, std::mt19937_64& rng) {
    std::array<Buffer, 3> scratch;
    for (auto& b : scratch) b = gpu.make_codeword_buffer();
    std::vector<uint64_t> words(size_t(gpu.padding_size()) * 4);
    for (auto kind : cache.layout()) {
        auto encoder = ligero::core::preprocessing::detail::encoder::builder(gpu);
        for (size_t row = 0; row < kind; ++row) {
            // Nonzero random mask/padding values exercise the full degree k-1,
            // not merely the unmasked message prefix used by today's prototype.
            for (size_t i = 0; i < gpu.padding_size(); ++i) {
                for (size_t limb = 0; limb < 4; ++limb) words[4 * i + limb] = rng();
                words[4 * i + 3] &= 0x1fffffffffffffffull;
            }
            gpu.write_buffer_clear(scratch[row], words.data(), words.size());
            encoder.encode(scratch[row]);
        }
        encoder.build().run();
        cache.append(std::span<const Buffer>(scratch).first(kind));
    }
    cache.require_complete();
}
int main(int argc, char** argv) {
    try {
        require(argc <= 2, "Usage: hybrid_fused_tests_test [SHADER_DIRECTORY]");
        const auto shader = argc == 2 ? std::filesystem::path(argv[1])
            : std::filesystem::path(PROJECT_ROOT_DIR) / "shader";
        namespace bn = ligero::ff::bn254;
        const auto wk = bn::message_root.pow_2exp(18);
        const auto w2k = bn::message_root.pow_2exp(17);
        const auto wn = bn::codeword_root.pow_2exp(16);
        require(w2k * (wn * wn) == Field{1u}, "Subdomain root reversal invariant changed");
        GPU gpu; gpu.webgpu_init(1024, shader);
        gpu.ntt_init(832, 1024, 4096, Field::modulus(), wk.data(), w2k.data(), wn.data());
        std::mt19937_64 rng(0x726f7774696c6573ull);
        const std::array<h::challenges<Field>, 3> challenges{{
            {Field{0u}, Field{0u}, Field{0u}, Field{0u}, Field{0u}},
            {Field{1u}, Field{1u}, Field{1u}, Field{1u}, Field{1u}},
            {Field{13u}, Field{17u}, Field{19u}, Field{23u}, Field{29u}}}};
        for (bool split_slabs : {false, true}) {
            std::vector<uint32_t> layout{1, 3, 1, 3, 3, 1};
            if (!split_slabs) for (size_t i = 0; i < 20; ++i) layout.push_back(i % 3 ? 3 : 1);
            const size_t chunk = split_slabs ? 2 * 4096 * 32 : Cache::default_chunk_bytes;
            Cache values(gpu, layout, chunk), coefficients(gpu, layout, chunk);
            fill(gpu, values, rng); fill(gpu, coefficients, rng);
            for (const auto& rnd : challenges) {
                h::proof original, factored, fused, narrow_tiles;
                reference(gpu, rnd, values, coefficients, original, false);
                reference(gpu, rnd, values, coefficients, factored, true);
                require(equal(original, factored), "Fingerprint factoring changed a response");
                h::detail::derive_fused_cached_rows(gpu, rnd, layout, values.rows(),
                                                   coefficients.rows(), fused, shader);
                if (!equal(original, fused)) {
                    std::cerr << "Mismatch code1=" << (original.code1 == fused.code1)
                        << " code2=" << (original.code2 == fused.code2)
                        << " linear=" << (original.linear == fused.linear)
                        << " quadratic=" << (original.quadratic == fused.quadratic)
                        << " fingerprint=" << (original.fingerprint == fused.fingerprint) << '\n';
                    throw std::runtime_error("Fused subdomain tests changed a response");
                }
                h::detail::derive_fused_cached_rows(gpu, rnd, layout, values.rows(),
                                                   coefficients.rows(), narrow_tiles, shader, 3);
                require(equal(original, narrow_tiles), "Tile boundaries changed a response");
            }
            h::proof ignored;
            rejected([&] { h::detail::derive_fused_cached_rows(gpu, challenges[0], layout,
                values.rows().first(values.row_count() - 1), coefficients.rows(), ignored, shader); });
            rejected([&] { h::detail::derive_fused_cached_rows(gpu, challenges[0], layout,
                values.rows(), coefficients.rows(), ignored, shader, 2); });
        }
        std::cout << "hybrid fused tests: all five full responses match unfactored reference; "
                     "random padding, zero/one challenges, tile/slab crossings, and repeated finalization passed\n";
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
