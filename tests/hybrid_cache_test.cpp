#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

#include <array>
#include <filesystem>
#include <iostream>
#include <span>
#include <stdexcept>
#include <vector>

namespace h = ligero::core::hybrid;
namespace p = ligero::core::preprocessing;
using cache_type = h::detail::encoded_rows;
using buffer = ligero::webgpu::buffer_view;

namespace {

void require(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

template <typename Action>
void require_rejected(Action action, const char* message) {
    try { action(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}

constexpr uint32_t k = 1024, n = 4 * k, limbs = 8;

uint32_t sentinel(uint32_t matrix, size_t row, uint32_t column, uint32_t limb) {
    return (matrix << 28) | (uint32_t(row + 1) << 20) | (column << 4) | limb;
}

std::vector<uint32_t> row_words(uint32_t matrix, size_t row) {
    std::vector<uint32_t> words(n * limbs);
    for (uint32_t column = 0; column < n; ++column)
        for (uint32_t limb = 0; limb < limbs; ++limb)
            words[column * limbs + limb] = sentinel(matrix, row, column, limb);
    return words;
}

void fill_cache(ligero::webgpu_context& gpu, cache_type& cache,
                std::array<buffer, 3>& scratch, uint32_t matrix) {
    size_t physical_row = 0;
    const std::vector<uint32_t> poison(n * limbs, 0xdeadbeef);
    for (const auto kind : cache.layout()) {
        for (size_t component = 0; component < kind; ++component) {
            const auto words = row_words(matrix, physical_row++);
            gpu.write_buffer(scratch[component], words.data(), words.size());
        }
        cache.append(std::span<const buffer>(scratch).first(kind));
        // Reusing the original allocation must not mutate retained codewords.
        for (const auto& row : scratch)
            gpu.write_buffer(row, poison.data(), poison.size());
    }
    cache.require_complete();
    physical_row = 0;
    for (size_t event = 0; event < cache.layout().size(); ++event)
        for (const auto& row : cache.event(event))
            require(gpu.copy_to_host<uint32_t>(row) == row_words(matrix, physical_row++),
                    "Cached codeword changed after scratch overwrite");
}

void fill_cache_in_encoder(ligero::webgpu_context& gpu, cache_type& cache,
                           std::array<buffer, 3>& scratch, uint32_t matrix) {
    const size_t row_bytes = n * limbs * sizeof(uint32_t);
    std::vector<uint32_t> source_words;
    for (size_t row = 0; row < cache.row_count(); ++row) {
        const auto words = row_words(matrix, row);
        source_words.insert(source_words.end(), words.begin(), words.end());
    }
    auto source = gpu.make_device_buffer(source_words.size() * sizeof(uint32_t));
    gpu.write_buffer(source, source_words.data(), source_words.size());
    auto encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
    size_t physical_row = 0;
    for (auto kind : cache.layout()) {
        for (size_t component = 0; component < kind; ++component, ++physical_row)
            wgpuCommandEncoderCopyBufferToBuffer(encoder, source.get(), physical_row * row_bytes,
                                                 scratch[component].get(), 0, row_bytes);
        cache.append(encoder, std::span<const buffer>(scratch).first(kind));
        // All events share this encoder. The retained copies must observe the
        // preceding producer, never the following clear or next event's data.
        for (const auto& row : scratch)
            wgpuCommandEncoderClearBuffer(encoder, row.get(), 0, row_bytes);
        if (physical_row < cache.row_count())
            require_rejected([&] { cache.require_complete(); }, "Partial recorded cache accepted");
    }
    auto command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    gpu.submit(command);
    cache.require_complete();
    physical_row = 0;
    for (size_t event = 0; event < cache.layout().size(); ++event)
        for (const auto& row : cache.event(event))
            require(gpu.copy_to_host<uint32_t>(row) == row_words(matrix, physical_row++),
                    "Recorded cache copies lost producer/scratch ordering");
}

void check_samples(const cache_type& cache, const std::vector<uint32_t>& indices,
                   uint32_t matrix, bool stage1) {
    std::vector<p::sampled_row> sampled;
    // Both quadratic events straddle a two-row readback chunk boundary.
    cache.sample(indices.size(), stage1, sampled, 2);
    require(sampled.size() == cache.layout().size(), "Wrong sampled event count");
    size_t physical_row = 0;
    for (size_t event = 0; event < sampled.size(); ++event) {
        const auto kind = cache.layout()[event];
        using enum p::sampled_row_tag;
        const auto expected_tag = stage1
            ? (kind == 1 ? stage1_linear_witness : stage1_quadratic_witness)
            : (kind == 1 ? stage2_linear_randomness : stage2_quadratic_randomness);
        require(sampled[event].tag == expected_tag, "Wrong sampled stage/event tag");
        std::vector<uint32_t> expected;
        for (size_t component = 0; component < kind; ++component, ++physical_row)
            for (const auto column : indices)
                for (uint32_t limb = 0; limb < limbs; ++limb)
                    expected.push_back(sentinel(matrix, physical_row, column, limb));
        require(sampled[event].flattened_limbs == expected,
                "Sampled columns or quadratic components have the wrong values/order");
    }
}

} // namespace

int main(int argc, char** argv) {
    try {
        require(argc <= 2, "Usage: hybrid_cache_test [SHADER_DIRECTORY]");
        const auto shaders = argc == 2 ? std::filesystem::path(argv[1])
                                      : std::filesystem::path(PROJECT_ROOT_DIR) / "shader";
        namespace bn = ligero::ff::bn254;
        const auto omega_k = bn::message_root.pow_2exp(bn::message_root.order_log2() - 10);
        const auto omega_2k = bn::message_root.pow_2exp(bn::message_root.order_log2() - 11);
        const auto omega_n = bn::codeword_root.pow_2exp(bn::codeword_root.order_log2() - 12);
        ligero::webgpu_context gpu;
        gpu.webgpu_init(k, shaders);
        gpu.ntt_init(k - 192, k, n, ligero::ff::bn254fr::modulus(),
                     omega_k.data(), omega_2k.data(), omega_n.data());
        std::array<buffer, 3> scratch;
        for (auto& row : scratch) row = gpu.make_codeword_buffer();
        const size_t row_bytes = n * limbs * sizeof(uint32_t);
        const std::vector<uint32_t> layout{1, 3, 1, 3};
        cache_type stage1(gpu, layout, 2 * row_bytes), stage2(gpu, layout, 2 * row_bytes);
        require(stage1.bytes() == 8 * row_bytes && stage1.row_count() == 8,
                "Incorrect encoded cache size");
        require_rejected([&] { stage1.require_complete(); }, "Incomplete cache accepted");
        require_rejected([&] { (void)stage1.event(0); }, "Incomplete event access accepted");
        require_rejected([&] { stage1.append(scratch); }, "Wrong append event kind accepted");
        const std::array<buffer, 1> short_row{scratch[0].slice_bytes(0, row_bytes / 2)};
        require_rejected([&] { stage1.append(short_row); }, "Short codeword accepted");
        auto encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
        require_rejected([&] { stage2.append(encoder, scratch); }, "Wrong recorded event kind accepted");
        require_rejected([&] { stage2.append(encoder, short_row); }, "Short recorded codeword accepted");
        require_rejected([&] { stage2.append(nullptr, std::span<const buffer>(scratch).first(1)); },
                         "Null cache command encoder accepted");
        wgpuCommandEncoderRelease(encoder);
        require_rejected([&] { cache_type invalid(gpu, {1, 2}); }, "Invalid row layout accepted");
        require_rejected([&] { cache_type invalid(gpu, layout, row_bytes - 1); },
                         "Insufficient cache slab size accepted");
        fill_cache(gpu, stage1, scratch, 1);
        fill_cache_in_encoder(gpu, stage2, scratch, 2);
        require_rejected([&] { (void)stage1.event(layout.size()); }, "Out-of-range event accepted");
        require_rejected([&] { stage1.append(std::span<const buffer>(scratch).first(1)); },
                         "Append after completion accepted");
        // The sampling shader has the protocol's fixed 192-column shape.
        std::vector<uint32_t> indices{n - 1, 0};
        for (uint32_t i = 2; i < 192; ++i) indices.push_back((73 * i + 17) % n);
        gpu.sampling_init(indices);
        check_samples(stage1, indices, 1, true);
        check_samples(stage2, indices, 2, false);
        stage1.reset();
        require_rejected([&] { (void)stage1.rows(); }, "Reset cache exposed stale rows");
        fill_cache_in_encoder(gpu, stage1, scratch, 3);
        std::rotate(indices.begin(), indices.begin() + 1, indices.end());
        gpu.sampling_init(indices); // updates the resident sampling pipeline
        check_samples(stage1, indices, 3, true);
        check_samples(stage2, indices, 2, false);
        std::vector<p::sampled_row> output;
        require_rejected([&] { stage1.sample(0, true, output); }, "Empty sample accepted");
        require_rejected([&] { stage1.sample(191, true, output); }, "Shader-incompatible sample count accepted");
        require_rejected([&] { stage1.sample(n + 1, true, output); }, "Oversize sample accepted");
        require_rejected([&] { stage1.sample(indices.size(), true, output, 0); },
                         "Empty readback chunk accepted");
        std::cout << "hybrid GPU encoded cache tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
