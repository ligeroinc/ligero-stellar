#pragma once
#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/core/hybrid/poseidon_protocol.hpp>

namespace ligero::core::hybrid::detail {

// Encode the fixed relation's challenge-dependent coefficients. No hash,
// commitment root, or Merkle tree is computed for this matrix.
template <ff::FiniteField Field>
void encode_coefficients(webgpu_context& gpu, std::span<const Field> b,
                         const std::vector<uint32_t>& layout, encoded_rows& cache,
                         size_t capacity = 64) {
    const size_t k = gpu.padding_size(), ell = gpu.message_size(), n = gpu.encoding_size();
    const size_t row_bytes = n * 32u, message_bytes = k * 32u;
    size_t count = 0; for (auto kind : layout) count += kind;
    if (b.size() != 1 + count * ell) throw std::runtime_error("Wrong coefficient matrix width");
    capacity = std::max<size_t>(3, std::min(capacity, 64u * 1024u * 1024u / row_bytes));
    auto messages = gpu.make_device_buffer(capacity * message_bytes);
    auto encoded = gpu.make_device_buffer(capacity * row_bytes);
    std::vector<uint64_t> host(capacity * k * 4);
    std::vector<webgpu::buffer_view> rows;
    for (size_t i = 0; i < capacity; ++i) rows.push_back(encoded.slice_bytes(i*row_bytes, row_bytes));
    size_t pending = 0, column = 1;
    std::vector<size_t> events;
    auto flush = [&] {
        if (!pending) return;
        gpu.write_buffer(messages, host.data(), pending*k*4);
        auto command_encoder = wgpuDeviceCreateCommandEncoder(gpu.device(), nullptr);
        for (size_t row = 0; row < pending; ++row) {
            wgpuCommandEncoderCopyBufferToBuffer(command_encoder, messages.get(), row*message_bytes,
                encoded.get(), row*row_bytes, message_bytes);
            wgpuCommandEncoderClearBuffer(command_encoder, encoded.get(), row*row_bytes+message_bytes, row_bytes-message_bytes);
        }
        auto pass = wgpuCommandEncoderBeginComputePass(command_encoder, nullptr);
        gpu.encode_ntt_batch_device_kernel(pass, gpu.bind_ntt(encoded.slice_bytes(0,pending*row_bytes)), pending);
        wgpuComputePassEncoderEnd(pass); wgpuComputePassEncoderRelease(pass);
        size_t offset = 0;
        for (auto kind : events) {
            cache.append(command_encoder, std::span<const webgpu::buffer_view>(rows).subspan(offset,kind));
            offset += kind;
        }
        auto command = wgpuCommandEncoderFinish(command_encoder, nullptr);
        wgpuCommandEncoderRelease(command_encoder); gpu.submit(command);
        pending = 0; events.clear();
    };
    for (auto kind : layout) {
        if (pending+kind > capacity) flush();
        for (size_t component = 0; component < kind; ++component) {
            auto out = std::span<uint64_t>(host).subspan((pending+component)*k*4,k*4);
            std::fill(out.begin(),out.end(),0);
            for (size_t i = 0; i < ell; ++i) b[column++].export_limbs(out.begin()+i*4,4);
        }
        pending += kind; events.push_back(kind);
    }
    flush(); cache.require_complete();
}

// Materialize the encoded matrix once, then hash independent columns on all
// CPU workers. The GPU retains its row cache for the three algebraic tests.
inline std::vector<digest> poseidon_column_leaves(webgpu_context& gpu,std::span<const webgpu::buffer_view> rows) {
    const size_t n=gpu.encoding_size(),row_words=n*8;
    std::vector<uint32_t> words(rows.size()*row_words);
    for (size_t first=0;first<rows.size();) {
        size_t count=1;
        while(first+count<rows.size() && rows[first+count].get()==rows[first].get() &&
              rows[first+count].offset()==rows[first].offset()+count*row_words*4) ++count;
        auto packed=webgpu::buffer_view(rows[first].storage(),rows[first].offset(),count*row_words*4);
        auto chunk=gpu.copy_to_host<uint32_t>(packed);
        std::copy(chunk.begin(),chunk.end(),words.begin()+first*row_words); first+=count;
    }
    std::vector<digest> leaves(n);
    poseidon_parallel(n,[&](size_t begin,size_t end) {
        for(size_t column=begin;column<end;++column) {
            poseidon1<poseidon_field>::sponge hash(poseidon1_domain::column);
            for(size_t row=0;row<rows.size();++row)
                hash.absorb_limbs(std::span<const uint32_t>(words).subspan(row*row_words+column*8,8));
            leaves[column]=poseidon_digest(hash.finish());
        }
    });
    return leaves;
}

inline std::vector<digest> poseidon_column_leaves(webgpu_context& gpu,const encoded_rows& cache) {
    return poseidon_column_leaves(gpu,cache.rows());
}

// Existing GPU sampling uniforms reserve the old maximum q=192 slots. Pad
// only the internal gather dispatch, then discard unused slots row by row.
inline void sample_columns(webgpu_context& gpu, const encoded_rows& cache,
                           const std::vector<uint32_t>& indices, bool stage1,
                           std::vector<preprocessing::sampled_row>& result) {
    if (indices.empty() || indices.size() > vm::params::sample_size)
        throw std::runtime_error("Unsupported column sample count");
    auto padded = indices; padded.resize(vm::params::sample_size, indices.front());
    gpu.sampling_init(padded);
    cache.sample(vm::params::sample_size,stage1,result);
    if (indices.size() == vm::params::sample_size) return;
    for (size_t event = 0; event < result.size(); ++event) {
        auto& words = result[event].flattened_limbs;
        for (size_t component = 0; component < cache.layout()[event]; ++component)
            std::copy_n(words.begin()+component*vm::params::sample_size*8,indices.size()*8,
                        words.begin()+component*indices.size()*8);
        words.resize(cache.layout()[event]*indices.size()*8);
    }
}
} // namespace ligero::core::hybrid::detail
