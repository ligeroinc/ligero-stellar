// Copyright (C) 2023-2026 Ligero, Inc. Licensed under Apache-2.0.
#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <span>
#include <stdexcept>
#include <vector>

#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/core/hybrid/detail/poseidon_sparse_constants.hpp>
#include <ligetron/core/hybrid/poseidon_protocol.hpp>

namespace ligero::core::hybrid::detail::gpu_poseidon {

enum class kernel_variant { scalar, cooperative, sparse };

// The GPU computes canonical field digests in the same heap order as
// poseidon_tree. Only this small tree is downloaded; encoded witness rows stay
// on the device. Keeping the complete heap permits the existing compact opening
// format without additional GPU work after Fiat--Shamir selects the columns.
struct result {
    std::vector<digest> nodes;
    double column_seconds = 0;
    double tree_seconds = 0;
    double gpu_tree_seconds = 0;
    double cpu_top_seconds = 0;
    double readback_seconds = 0;
    double total_seconds = 0;
    size_t physical_rows = 0;
    size_t input_bytes = 0;
    size_t readback_bytes = 0;
    size_t column_dispatches = 0;
    size_t cpu_top_nodes = 0;

    size_t width() const { return (nodes.size() + 1) / 2; }
    const digest& root() const { return nodes.at(0); }
    std::span<const digest> leaves() const {
        if (nodes.empty()) return {};
        return std::span<const digest>(nodes).subspan(width() - 1);
    }
    decommitment decommit(const std::vector<uint32_t>& indices) const {
        if (nodes.empty()) throw std::logic_error("GPU Poseidon tree is empty");
        if (!std::is_sorted(indices.begin(), indices.end()) ||
            std::adjacent_find(indices.begin(), indices.end()) != indices.end() ||
            (!indices.empty() && indices.back() >= width()))
            throw std::invalid_argument("Invalid GPU Poseidon opening indices");
        decommitment opening(nodes.size(), indices);
        for (auto position : validation::sibling_positions(indices, nodes.size()))
            opening.insert(position, nodes.at(position));
        return opening;
    }
};

class program {
    using clock = std::chrono::steady_clock;
    static double elapsed(clock::time_point begin) {
        return std::chrono::duration<double>(clock::now() - begin).count();
    }
    struct tile {
        webgpu::buffer_view rows;
        uint32_t first, count;
    };

public:
    static constexpr size_t workgroup_size = 64;
    static constexpr size_t default_rows_per_tile = 16;

    // Shader compilation, field constants and persistent workspace allocation
    // belong in fixed preprocessing. The first warmup establishes the dimensions.
    program(webgpu_context& gpu, std::filesystem::path shader_root = {},
            size_t rows_per_tile = default_rows_per_tile,
            kernel_variant variant = kernel_variant::scalar,
            size_t cpu_top_parent_threshold = 0)
        : gpu_(gpu), rows_per_tile_(rows_per_tile),
          items_per_workgroup_(variant == kernel_variant::cooperative ? 8 : workgroup_size),
          cpu_top_parent_threshold_(cpu_top_parent_threshold) {
        if (!rows_per_tile_) throw std::invalid_argument("GPU Poseidon tile cannot be empty");
        if (!wgpuDeviceGetLimits(gpu_.device(), &limits_))
            throw std::runtime_error("Cannot query GPU Poseidon device limits");
        if (limits_.maxComputeInvocationsPerWorkgroup < workgroup_size ||
            limits_.maxComputeWorkgroupSizeX < workgroup_size)
            throw std::runtime_error("GPU cannot run Poseidon workgroups");
        if (shader_root.empty()) shader_root = std::filesystem::current_path() / "shader";
        shader_ = webgpu::load_shader(gpu_.device(), shader_root / "hybrid_poseidon.wgsl");
        WGPUComputePipelineDescriptor columns_desc{
            .label = {"Hybrid Poseidon column tiles", WGPU_STRLEN},
            .compute = {.module = shader_, .entryPoint = {
                variant == kernel_variant::cooperative ? "poseidon_columns_cooperative" :
                variant == kernel_variant::sparse ? "poseidon_columns_sparse" : "poseidon_columns", WGPU_STRLEN}}};
        columns_ = wgpuDeviceCreateComputePipeline(gpu_.device(), &columns_desc);
        WGPUComputePipelineDescriptor merkle_desc{
            .label = {"Hybrid Poseidon Merkle level", WGPU_STRLEN},
            .compute = {.module = shader_, .entryPoint = {
                variant == kernel_variant::cooperative ? "poseidon_merkle_cooperative" :
                variant == kernel_variant::sparse ? "poseidon_merkle_sparse" : "poseidon_merkle", WGPU_STRLEN}}};
        merkle_ = wgpuDeviceCreateComputePipeline(gpu_.device(), &merkle_desc);
        columns_layout_ = wgpuComputePipelineGetBindGroupLayout(columns_, 0);
        merkle_layout_ = wgpuComputePipelineGetBindGroupLayout(merkle_, 0);
        std::vector<uint32_t> words;
        words.reserve((poseidon1_constants::rc.size() + poseidon1_constants::mds.size() +
            poseidon_sparse_constants::partial.size() + poseidon_sparse_constants::restore_matrix.size() +
            poseidon_sparse_constants::restore_offset.size()) * 8);
        auto append = [&](const char* text) {
            poseidon_field value;
            value = text;
            const auto mont = poseidon1_detail::scalar::from_field(value);
            for (auto limb : mont.limbs) {
                words.push_back(uint32_t(limb)); words.push_back(uint32_t(limb >> 32));
            }
        };
        for (auto value : poseidon1_constants::rc) append(value);
        for (auto value : poseidon1_constants::mds) append(value);
        // Audited change-of-basis constants for an algebraically identical
        // partial-round implementation. The original 365 fields remain at the
        // same offsets so baseline kernels and regression tests remain usable.
        for (auto value : poseidon_sparse_constants::partial) append(value);
        for (auto value : poseidon_sparse_constants::restore_matrix) append(value);
        for (auto value : poseidon_sparse_constants::restore_offset) append(value);
        constants_ = gpu_.make_device_buffer(words.size() * sizeof(uint32_t));
        gpu_.write_buffer(constants_, words.data(), words.size());
        dummy_ = gpu_.make_device_buffer(32);
        gpu_.clear_buffer(dummy_);
    }

    ~program() {
        if (columns_layout_) wgpuBindGroupLayoutRelease(columns_layout_);
        if (merkle_layout_) wgpuBindGroupLayoutRelease(merkle_layout_);
        if (columns_) wgpuComputePipelineRelease(columns_);
        if (merkle_) wgpuComputePipelineRelease(merkle_);
        if (shader_) wgpuShaderModuleRelease(shader_);
    }
    program(const program&) = delete;
    program& operator=(const program&) = delete;

    // Rows are canonical BN254 Fr, eight little-endian u32 limbs per element,
    // as produced by the existing encoding kernels. They need not be contiguous.
    result commit(std::span<const webgpu::buffer_view> rows, size_t width) {
        const auto begin = clock::now();
        const size_t row_bytes = checked_width(width);
        if (rows.size() > UINT32_MAX || rows.size() > SIZE_MAX / row_bytes)
            throw std::invalid_argument("GPU Poseidon row count exceeds supported range");
        for (const auto& row : rows)
            if (row.size() != row_bytes)
                throw std::invalid_argument("GPU Poseidon row has the wrong width");
        prepare(width);
        const auto tiles = make_tiles(rows, row_bytes);
        const size_t stride = std::max<size_t>(256, limits_.minUniformBufferOffsetAlignment);
        auto uniforms = gpu_.make_uniform_buffer(tiles.size() * stride);
        std::vector<uint32_t> uniform_words(tiles.size() * stride / sizeof(uint32_t));
        const auto domain = uint64_t(poseidon1_domain::column);
        for (size_t i = 0; i < tiles.size(); ++i) {
            auto* words = uniform_words.data() + i * stride / sizeof(uint32_t);
            words[0] = uint32_t(width); words[1] = tiles[i].count; words[2] = tiles[i].first;
            words[3] = (i == 0 ? 1u : 0u) | (i + 1 == tiles.size() ? 2u : 0u);
            words[4] = uint32_t(domain); words[5] = uint32_t(domain >> 32);
        }
        gpu_.write_buffer(uniforms, uniform_words.data(), uniform_words.size());
        std::vector<webgpu::buffer_binding> bindings;
        bindings.reserve(tiles.size());
        for (size_t i = 0; i < tiles.size(); ++i) {
            bindings.push_back(bind(false, {tiles[i].rows, states_,
                uniforms.slice_bytes(i * stride, 32), constants_}));
            // Keep individual command buffers bounded as well as individual
            // dispatches. A large ECDSA matrix can need dozens of tiles; one
            // enormous Metal command buffer can trip the device watchdog.
            auto encoder = wgpuDeviceCreateCommandEncoder(gpu_.device(), nullptr);
            dispatch(encoder, columns_, bindings.back(), width);
            if (i + 1 == tiles.size()) {
                // FINAL exposes the canonical digest in state lane zero. The
                // other lanes retain Montgomery scratch values on the device.
                wgpuCommandEncoderCopyBufferToBuffer(encoder, states_.get(), states_.offset(),
                    nodes_.get(), (width - 1) * 32, width * 32);
            }
            submit(encoder);
        }
        gpu_.device_synchronize();
        result output;
        output.column_seconds = elapsed(begin);
        output.physical_rows = rows.size();
        output.input_bytes = rows.size() * row_bytes;
        output.column_dispatches = tiles.size();
        finish_tree(width, output);
        output.total_seconds = elapsed(begin);
        return output;
    }

    // Independent test/support path for known canonical leaf digests. Uses the
    // exact unpadded two-input Merkle compression kernel, including width one.
    result build_tree(std::span<const digest> leaves) {
        const auto begin = clock::now();
        checked_width(leaves.size());
        prepare(leaves.size());
        std::vector<uint32_t> words;
        words.reserve(leaves.size() * 8);
        for (const auto& leaf : leaves) {
            (void)poseidon_digest_field(leaf); // reject noncanonical inputs
            for (size_t i = 0; i < 8; ++i) {
                uint32_t word = 0;
                for (size_t j = 0; j < 4; ++j) word |= uint32_t(leaf.data[4 * i + j]) << (8 * j);
                words.push_back(word);
            }
        }
        gpu_.write_buffer(nodes_.slice_bytes((leaves.size() - 1) * 32, leaves.size() * 32),
                          words.data(), words.size());
        gpu_.device_synchronize();
        result output;
        output.column_seconds = elapsed(begin); // host leaf upload in this support path
        finish_tree(leaves.size(), output);
        output.total_seconds = elapsed(begin);
        return output;
    }

private:
    size_t checked_width(size_t width) const {
        if (!std::has_single_bit(width) || width > UINT32_MAX / 2u)
            throw std::invalid_argument("GPU Poseidon width must be a supported power of two");
        const uint64_t storage_limit = std::min<uint64_t>(limits_.maxStorageBufferBindingSize, limits_.maxBufferSize);
        if (width > storage_limit / (5u * 32u) ||
            (width + items_per_workgroup_ - 1) / items_per_workgroup_ > limits_.maxComputeWorkgroupsPerDimension)
            throw std::invalid_argument("GPU Poseidon workspace exceeds device limits");
        return width * 32;
    }
    void prepare(size_t width) {
        if (width_ == width) return;
        states_ = gpu_.make_device_buffer(width * 5u * 32u);
        nodes_ = gpu_.make_device_buffer((2u * width - 1) * 32u);
        width_ = width;
    }
    std::vector<tile> make_tiles(std::span<const webgpu::buffer_view> rows, size_t row_bytes) {
        const size_t storage_limit = size_t(std::min<uint64_t>(limits_.maxStorageBufferBindingSize, limits_.maxBufferSize));
        const size_t capacity = std::min(rows_per_tile_, storage_limit / row_bytes);
        if (!capacity) throw std::invalid_argument("GPU Poseidon row exceeds binding limits");
        std::vector<tile> tiles;
        if (rows.empty()) { tiles.push_back({dummy_, 0, 0}); return tiles; }
        for (size_t first = 0; first < rows.size();) {
            const size_t count = std::min(capacity, rows.size() - first);
            bool contiguous = rows[first].offset() % limits_.minStorageBufferOffsetAlignment == 0;
            for (size_t i = 1; contiguous && i < count; ++i)
                contiguous = rows[first + i].get() == rows[first].get() &&
                    rows[first + i].offset() == rows[first].offset() + i * row_bytes;
            webgpu::buffer_view packed;
            if (contiguous) packed = {rows[first].storage(), rows[first].offset(), count * row_bytes};
            else {
                packed = gpu_.make_device_buffer(count * row_bytes);
                auto encoder = wgpuDeviceCreateCommandEncoder(gpu_.device(), nullptr);
                for (size_t i = 0; i < count; ++i)
                    wgpuCommandEncoderCopyBufferToBuffer(encoder, rows[first + i].get(), rows[first + i].offset(),
                        packed.get(), i * row_bytes, row_bytes);
                submit(encoder);
            }
            tiles.push_back({packed, uint32_t(first), uint32_t(count)});
            first += count;
        }
        return tiles;
    }
    webgpu::buffer_binding bind(bool merkle, std::vector<webgpu::buffer_view> buffers) {
        std::vector<WGPUBindGroupEntry> entries;
        for (size_t i = 0; i < buffers.size(); ++i)
            entries.push_back({.binding = uint32_t(i + (merkle ? 1 : 0)),
                .buffer = buffers[i].get(), .offset = buffers[i].offset(), .size = buffers[i].size()});
        WGPUBindGroupDescriptor desc{.layout = merkle ? merkle_layout_ : columns_layout_,
            .entryCount = entries.size(), .entries = entries.data()};
        return {wgpuDeviceCreateBindGroup(gpu_.device(), &desc), std::move(buffers)};
    }
    void dispatch(WGPUCommandEncoder encoder, WGPUComputePipeline pipeline,
                  const webgpu::buffer_binding& binding, size_t count) {
        // Distinct passes make state/heap dependencies explicit between tiles
        // and Merkle levels, including on Metal's resource hazard tracker.
        auto pass = wgpuCommandEncoderBeginComputePass(encoder, nullptr);
        wgpuComputePassEncoderSetPipeline(pass, pipeline);
        wgpuComputePassEncoderSetBindGroup(pass, 0, binding.get(), 0, nullptr);
        wgpuComputePassEncoderDispatchWorkgroups(pass, uint32_t((count + items_per_workgroup_ - 1) / items_per_workgroup_), 1, 1);
        wgpuComputePassEncoderEnd(pass); wgpuComputePassEncoderRelease(pass);
    }
    void submit(WGPUCommandEncoder encoder) {
        auto command = wgpuCommandEncoderFinish(encoder, nullptr);
        wgpuCommandEncoderRelease(encoder);
        gpu_.submit(command);
    }
    void finish_tree(size_t width, result& output) {
        auto phase = clock::now();
        size_t first_cpu_width = width / 2;
        size_t gpu_levels = 0;
        while (first_cpu_width > cpu_top_parent_threshold_) {
            ++gpu_levels;
            first_cpu_width /= 2;
        }
        if (gpu_levels) {
            const size_t levels = gpu_levels;
            const size_t stride = std::max<size_t>(256, limits_.minUniformBufferOffsetAlignment);
            auto uniforms = gpu_.make_uniform_buffer(levels * stride);
            std::vector<uint32_t> words(levels * stride / sizeof(uint32_t));
            for (size_t level = 0, count = width / 2; level < levels; ++level, count /= 2) {
                auto* p = words.data() + level * stride / sizeof(uint32_t);
                p[0] = uint32_t(width); p[1] = uint32_t(count); p[2] = uint32_t(count - 1);
            }
            gpu_.write_buffer(uniforms, words.data(), words.size());
            auto encoder = wgpuDeviceCreateCommandEncoder(gpu_.device(), nullptr);
            std::vector<webgpu::buffer_binding> bindings;
            bindings.reserve(levels);
            for (size_t level = 0, count = width / 2; level < levels; ++level, count /= 2) {
                bindings.push_back(bind(true, {nodes_, uniforms.slice_bytes(level * stride, 32), constants_}));
                dispatch(encoder, merkle_, bindings.back(), count);
            }
            submit(encoder);
            gpu_.device_synchronize();
        }
        output.gpu_tree_seconds = elapsed(phase);
        phase = clock::now();
        const auto words = gpu_.copy_to_host<uint32_t>(nodes_);
        output.nodes.resize(2u * width - 1);
        for (size_t i = 0; i < output.nodes.size(); ++i)
            for (size_t j = 0; j < 8; ++j)
                for (size_t byte = 0; byte < 4; ++byte)
                    output.nodes[i].data[4 * j + byte] = uint8_t(words[8 * i + j] >> (8 * byte));
        output.readback_bytes = words.size() * sizeof(uint32_t);
        output.readback_seconds = elapsed(phase);
        // Small upper levels have too little parallelism to fill the GPU.
        // Their independent parents use the existing CPU compression exactly;
        // all remaining heap nodes were already computed on the device. The
        // selected cutoff affects placement only, never any tree/hash bytes.
        phase = clock::now();
        for (size_t count = first_cpu_width; count; count /= 2) {
            const size_t start = count - 1;
            auto level = [&](size_t begin, size_t end) {
                for (size_t i = begin; i < end; ++i) {
                    const size_t parent = start + i;
                    output.nodes[parent] = poseidon_digest(poseidon1<poseidon_field>::compress(
                        poseidon_digest_field(output.nodes[2 * parent + 1]),
                        poseidon_digest_field(output.nodes[2 * parent + 2])));
                }
            };
            if (count >= 32) poseidon_parallel(count, level);
            else level(0, count);
            output.cpu_top_nodes += count;
        }
        output.cpu_top_seconds = elapsed(phase);
        output.tree_seconds = output.gpu_tree_seconds + output.cpu_top_seconds;
    }

    webgpu_context& gpu_;
    size_t rows_per_tile_, items_per_workgroup_, cpu_top_parent_threshold_, width_ = 0;
    WGPULimits limits_ = WGPU_LIMITS_INIT;
    WGPUShaderModule shader_ = nullptr;
    WGPUComputePipeline columns_ = nullptr, merkle_ = nullptr;
    WGPUBindGroupLayout columns_layout_ = nullptr, merkle_layout_ = nullptr;
    webgpu::buffer_view constants_, dummy_, states_, nodes_;
};

} // namespace ligero::core::hybrid::detail::gpu_poseidon
