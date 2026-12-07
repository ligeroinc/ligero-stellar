#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <type_traits>
#include <vector>

#include <ligetron/core/hybrid/detail/derived_rows.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

namespace ligero::core::hybrid::detail {

// Unsupported device/domain sizes can use the existing full-domain cached path.
class fused_test_limit_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

namespace fused_tests_detail {

// Each immutable record holds the challenges for a physical row. Quadratic
// weights are used only at the first row of a triple; chronological code and
// s powers still advance across all three rows.
struct alignas(32) row_parameters {
    std::array<uint64_t, 4> alpha, beta, lambda, gamma;
    std::array<uint32_t, 4> kind{};
};
static_assert(sizeof(row_parameters) == 160);

struct tile {
    size_t first, count;
    webgpu::buffer_view values, coefficients;
};

inline bool contiguous(std::span<const webgpu::buffer_view> rows, size_t first,
                       size_t count, size_t row_bytes) {
    for (size_t i = 1; i < count; ++i)
        if (rows[first + i].get() != rows[first].get() ||
            rows[first + i].offset() != rows[first].offset() + i * row_bytes)
            return false;
    return true;
}

inline webgpu::buffer_view tile_view(webgpu_context& gpu,
                                    std::span<const webgpu::buffer_view> rows,
                                    size_t first, size_t count, size_t row_bytes) {
    if (contiguous(rows, first, count, row_bytes))
        return {rows[first].storage(), rows[first].offset(), count * row_bytes};
    // A quadratic triple can cross cache slab boundaries. Copy just that
    // exceptional event, keeping the normal tiled path entirely zero-copy.
    auto packed = gpu.make_device_buffer(count * row_bytes);
    auto encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
    for (size_t i = 0; i < count; ++i)
        wgpuCommandEncoderCopyBufferToBuffer(encoder, rows[first + i].get(),
            rows[first + i].offset(), packed.get(), i * row_bytes, row_bytes);
    auto command = wgpuCommandEncoderFinish(encoder, nullptr);
    wgpuCommandEncoderRelease(encoder);
    gpu.submit(command);
    return packed;
}

class program {
public:
    program(webgpu_context& gpu, std::filesystem::path shader_root) {
        if (shader_root.empty()) shader_root = std::filesystem::current_path() / "shader";
        shader_ = webgpu::load_shader(gpu.device(), shader_root / "hybrid_tests.wgsl");
        WGPUComputePipelineDescriptor aggregate_desc{
            .label = {"Hybrid fused test tiles", WGPU_STRLEN},
            .compute = {.module = shader_, .entryPoint = {"hybrid_aggregate", WGPU_STRLEN}}};
        aggregate_ = wgpuDeviceCreateComputePipeline(gpu.device(), &aggregate_desc);
        WGPUComputePipelineDescriptor reduce_desc{
            .label = {"Hybrid test tile reduction", WGPU_STRLEN},
            .compute = {.module = shader_, .entryPoint = {"hybrid_reduce", WGPU_STRLEN}}};
        reduce_ = wgpuDeviceCreateComputePipeline(gpu.device(), &reduce_desc);
        aggregate_layout_ = wgpuComputePipelineGetBindGroupLayout(aggregate_, 0);
        reduce_layout_ = wgpuComputePipelineGetBindGroupLayout(reduce_, 0);
    }
    ~program() {
        if (aggregate_layout_) wgpuBindGroupLayoutRelease(aggregate_layout_);
        if (reduce_layout_) wgpuBindGroupLayoutRelease(reduce_layout_);
        if (aggregate_) wgpuComputePipelineRelease(aggregate_);
        if (reduce_) wgpuComputePipelineRelease(reduce_);
        if (shader_) wgpuShaderModuleRelease(shader_);
    }
    program(const program&) = delete;
    program& operator=(const program&) = delete;
    WGPUComputePipeline aggregate() const { return aggregate_; }
    WGPUComputePipeline reduce() const { return reduce_; }

    webgpu::buffer_binding bind(webgpu_context& gpu, bool reduction,
                                std::vector<webgpu::buffer_view> buffers) const {
        std::vector<WGPUBindGroupEntry> entries;
        for (size_t i = 0; i < buffers.size(); ++i)
            entries.push_back({.binding = uint32_t(i + (reduction ? 5 : 0)),
                              .buffer = buffers[i].get(), .offset = buffers[i].offset(),
                              .size = buffers[i].size()});
        WGPUBindGroupDescriptor descriptor{
            .layout = reduction ? reduce_layout_ : aggregate_layout_,
            .entryCount = entries.size(), .entries = entries.data()};
        return {wgpuDeviceCreateBindGroup(gpu.device(), &descriptor), std::move(buffers)};
    }

private:
    WGPUShaderModule shader_ = nullptr;
    WGPUComputePipeline aggregate_ = nullptr, reduce_ = nullptr;
    WGPUBindGroupLayout aggregate_layout_ = nullptr, reduce_layout_ = nullptr;
};

} // namespace fused_tests_detail

/**
 * Fuse all five tests over row tiles on the even codeword subdomain, then
 * interpolate and extend the exact full-sized responses. Inputs are trusted
 * RS codewords of degree < k, so product rows have degree <= 2k-2.
 *
 * This path uses the protocol's BN254 roots: the message root is the inverse
 * of the codeword root. The reduction kernel reverses the 2k samples to match
 * the existing inverse_2k transform. Full commitment and response domains are
 * unchanged; neither codeword padding nor the transcript's row order changes.
 */
template <ff::FiniteField Field>
void derive_fused_cached_rows(webgpu_context& gpu, const challenges<Field>& randomness,
                              std::span<const uint32_t> layout,
                              std::span<const webgpu::buffer_view> values,
                              std::span<const webgpu::buffer_view> coefficients,
                              proof& sink, std::filesystem::path shader_root = {},
                              size_t rows_per_tile = 32, bool columns_only = false,
                              fused_tests_detail::program* preloaded_program = nullptr) {
    static_assert(std::is_same_v<Field, ff::bn254fr>, "Fused kernels use BN254 Fr");
    using namespace fused_tests_detail;
    const size_t width = gpu.encoding_size(), domain = 2u * gpu.padding_size();
    const size_t row_bytes = width * webgpu_context::device_bignum_type::num_bytes;
    if (!width || width != 2 * domain || (domain & (domain - 1)))
        throw fused_test_limit_error("Fused tests require the protocol n=4k domain");
    if (rows_per_tile < 3)
        throw std::invalid_argument("Fused test tiles require at least three rows");
    size_t physical_rows = 0;
    for (auto kind : layout) {
        if ((kind != 1 && kind != 3) || physical_rows > UINT32_MAX - kind)
            throw std::invalid_argument("Invalid fused test event layout");
        physical_rows += kind;
    }
    if (values.size() != physical_rows || coefficients.size() != physical_rows)
        throw std::invalid_argument("Fused test row count differs from trusted layout");
    for (size_t row = 0; row < physical_rows; ++row)
        if (values[row].size() != row_bytes || coefficients[row].size() != row_bytes)
            throw std::invalid_argument("Invalid fused test codeword size");
    if (!physical_rows) {
        sink.code1.assign(width * 8, 0); sink.code2 = sink.code1;
        sink.linear = sink.code1; sink.quadratic = sink.code1; sink.fingerprint = sink.code1;
        return;
    }
    WGPULimits limits = WGPU_LIMITS_INIT;
    if (!wgpuDeviceGetLimits(gpu.device(), &limits))
        throw std::runtime_error("Cannot query fused test device limits");
    rows_per_tile = std::min(rows_per_tile, size_t(limits.maxStorageBufferBindingSize) / row_bytes);
    if (rows_per_tile < 3) throw fused_test_limit_error("Device cannot bind a quadratic test triple");
    const size_t storage_limit = std::min(uint64_t(limits.maxStorageBufferBindingSize),
                                          limits.maxBufferSize);
    if (row_bytes > storage_limit / 5u ||
        physical_rows > storage_limit / sizeof(row_parameters))
        throw fused_test_limit_error("Fused test response or parameter buffer exceeds device limits");

    std::vector<row_parameters> weights(physical_rows);
    ff::power_sequence<Field> alpha(randomness.code1, 1u), beta(randomness.code2, 1u),
                              gamma(randomness.quadratic, 1u);
    Field lambda{1u}, stride;
    Field::powm_ui(stride, randomness.s, gpu.message_size());
    size_t physical = 0;
    for (auto kind : layout) {
        if (kind == 3) {
            weights[physical].kind[0] = 1;
            gamma.next().export_limbs(weights[physical].gamma.begin(), 4);
        }
        for (size_t i = 0; i < kind; ++i, ++physical) {
            alpha.next().export_limbs(weights[physical].alpha.begin(), 4);
            beta.next().export_limbs(weights[physical].beta.begin(), 4);
            lambda.export_limbs(weights[physical].lambda.begin(), 4);
            lambda *= stride;
        }
    }
    std::vector<tile> tiles;
    size_t first = 0, event = 0;
    while (event < layout.size()) {
        size_t count = layout[event++];
        while (event < layout.size() && count + layout[event] <= rows_per_tile &&
               contiguous(values, first, count + layout[event], row_bytes) &&
               contiguous(coefficients, first, count + layout[event], row_bytes))
            count += layout[event++];
        tiles.push_back({first, count, tile_view(gpu, values, first, count, row_bytes),
                                     tile_view(gpu, coefficients, first, count, row_bytes)});
        first += count;
    }
    const size_t partial_tile_bytes = 5u * domain * 32u;
    const size_t uniform_stride = std::max(size_t(256), size_t(limits.minUniformBufferOffsetAlignment));
    if (tiles.size() > storage_limit / partial_tile_bytes ||
        tiles.size() > limits.maxBufferSize / uniform_stride)
        throw fused_test_limit_error("Fused test working set exceeds device limits");
    const size_t partial_bytes = tiles.size() * partial_tile_bytes;
    auto parameters = gpu.make_device_buffer(weights.size() * sizeof(row_parameters));
    gpu.write_buffer_raw(parameters, weights.data(), weights.size() * sizeof(row_parameters));
    auto partial = gpu.make_device_buffer(partial_bytes);
    auto responses = gpu.make_device_buffer(5u * row_bytes);
    gpu.clear_buffer(responses); // upper coefficients stay zero after inverse_2k
    std::vector<uint32_t> uniform_words(tiles.size() * uniform_stride / sizeof(uint32_t));
    for (size_t i = 0; i < tiles.size(); ++i) {
        auto* p = uniform_words.data() + i * uniform_stride / sizeof(uint32_t);
        p[0] = uint32_t(tiles[i].count); p[1] = uint32_t(width); p[2] = uint32_t(domain);
        p[3] = uint32_t(i); p[4] = uint32_t(tiles[i].first); p[5] = uint32_t(tiles.size()); p[6] = columns_only;
    }
    auto uniforms = gpu.make_uniform_buffer(uniform_words.size() * sizeof(uint32_t));
    gpu.write_buffer(uniforms, uniform_words.data(), uniform_words.size());

    auto powers = gpu.make_codeword_buffer();
    std::vector<uint64_t> power_words(size_t(gpu.message_size()) * 4);
    Field power = randomness.s;
    for (size_t i = 0; i < gpu.message_size(); ++i) {
        power.export_limbs(power_words.begin() + 4 * i, 4);
        power *= randomness.s;
    }
    gpu.write_buffer_clear(powers, power_words.data(), power_words.size());
    if (!columns_only) preprocessing::detail::encoder::builder(gpu).encode(powers).build().run();

    std::optional<program> local_program;
    if (!preloaded_program) local_program.emplace(gpu, std::move(shader_root));
    auto& kernels = preloaded_program ? *preloaded_program : *local_program;
    std::vector<webgpu::buffer_binding> bindings;
    bindings.reserve(tiles.size());
    for (size_t i = 0; i < tiles.size(); ++i)
        bindings.push_back(kernels.bind(gpu, false, {tiles[i].values, tiles[i].coefficients,
            parameters, partial, uniforms.slice_bytes(i * uniform_stride, 32)}));
    auto reduction = kernels.bind(gpu, true,
        {partial, powers, responses, uniforms.slice_bytes(0, 32)});
    auto command_encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
    auto pass = wgpuCommandEncoderBeginComputePass(command_encoder, nullptr);
    wgpuComputePassEncoderSetPipeline(pass, kernels.aggregate());
    for (const auto& binding : bindings) {
        wgpuComputePassEncoderSetBindGroup(pass, 0, binding.get(), 0, nullptr);
        wgpuComputePassEncoderDispatchWorkgroups(pass, uint32_t((domain + 127) / 128), 1, 1);
    }
    wgpuComputePassEncoderSetPipeline(pass, kernels.reduce());
    wgpuComputePassEncoderSetBindGroup(pass, 0, reduction.get(), 0, nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass, uint32_t((domain + 127) / 128), 5, 1);
    wgpuComputePassEncoderEnd(pass);
    wgpuComputePassEncoderRelease(pass);
    auto command = wgpuCommandEncoderFinish(command_encoder, nullptr);
    wgpuCommandEncoderRelease(command_encoder);
    gpu.submit(command);
    for (size_t response = 0; response < 5; ++response) {
        if (columns_only && (response == 1 || response == 4)) continue;
        auto binding = gpu.bind_ntt(responses.slice_bytes(response * row_bytes, row_bytes));
        gpu.ntt_inverse_2k(binding);
        gpu.ntt_forward_n(binding);
    }
    auto host = gpu.copy_to_host<uint32_t>(responses);
    std::array<std::vector<uint32_t>*, 5> destinations{
        &sink.code1, &sink.code2, &sink.linear, &sink.quadratic, &sink.fingerprint};
    for (size_t i = 0; i < destinations.size(); ++i) {
        if (columns_only && (i == 1 || i == 4)) { destinations[i]->clear(); continue; }
        destinations[i]->assign(host.begin() + i * width * 8, host.begin() + (i + 1) * width * 8);
    }
}

} // namespace ligero::core::hybrid::detail
