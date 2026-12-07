#pragma once
#include <thread>
#include <unordered_map>
#include <ligetron/core/hybrid/poseidon1.hpp>
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/ff/bn254fr.hpp>

namespace ligero::core::hybrid {
using poseidon_field = ff::bn254fr;

inline digest poseidon_digest(const poseidon_field& value) {
    digest out{};
    const auto words = value.export_limbs();
    for (size_t i = 0; i < 8; ++i) for (size_t j = 0; j < 4; ++j) out.data[i*4+j] = words[i] >> (j*8);
    return out;
}
inline poseidon_field poseidon_digest_field(const digest& value) {
    std::array<uint32_t,8> words{};
    for (size_t i = 0; i < 32; ++i) words[i/4] |= uint32_t(value.data[i]) << (8*(i%4));
    return validation::field<poseidon_field>(words);
}
inline poseidon_field poseidon_hash(poseidon1_domain domain, std::initializer_list<poseidon_field> values) {
    return poseidon1<poseidon_field>::hash(domain,std::span<const poseidon_field>(values.begin(),values.size()));
}
inline poseidon_field poseidon_challenge(poseidon1_domain domain, const poseidon_field& state) {
    auto value = poseidon_hash(domain,{state});
    if (value == poseidon_field{}) throw std::runtime_error("Zero Poseidon transcript challenge");
    return value;
}

inline void poseidon_parallel(size_t count, auto function) {
#if defined(__EMSCRIPTEN__) && !defined(__EMSCRIPTEN_PTHREADS__)
    // The non-pthread browser build uses WebGPU for encoding and executes the
    // CPU hash loop directly; spawning std::jthread is unavailable there.
    function(0, count);
#else
    auto hardware = std::max(1u,std::thread::hardware_concurrency());
#if defined(__EMSCRIPTEN_PTHREADS__) && defined(LIGETRON_BROWSER_MAX_WORKERS)
    hardware = std::min<unsigned>(hardware,LIGETRON_BROWSER_MAX_WORKERS);
#endif
    const auto workers = std::min(count,size_t(hardware));
    std::vector<std::jthread> threads; std::vector<std::exception_ptr> errors(workers);
    for (size_t worker = 0; worker < workers; ++worker) threads.emplace_back([&,worker] {
        try { function(count*worker/workers,count*(worker+1)/workers); } catch (...) { errors[worker]=std::current_exception(); }
    });
    threads.clear(); for (auto error : errors) if (error) std::rethrow_exception(error);
#endif
}

class poseidon_tree {
    std::vector<digest> nodes_;
public:
    void assign(const std::vector<digest>& leaves) {
        if (!std::has_single_bit(leaves.size())) throw std::runtime_error("Poseidon tree needs power-of-two leaves");
        nodes_.resize(2*leaves.size()-1);
        std::copy(leaves.begin(),leaves.end(),nodes_.begin()+leaves.size()-1);
        for (size_t width=leaves.size()/2; width; width/=2) {
            const size_t start=width-1;
            poseidon_parallel(width,[&](size_t begin,size_t end) {
                for (size_t i=begin;i<end;++i) {
                    const size_t parent=start+i;
                    nodes_[parent]=poseidon_digest(poseidon1<poseidon_field>::compress(
                        poseidon_digest_field(nodes_[2*parent+1]),poseidon_digest_field(nodes_[2*parent+2])));
                }
            });
        }
    }
    const digest& root() const { return nodes_.at(0); }
    decommitment decommit(const std::vector<uint32_t>& indices) const {
        decommitment out(nodes_.size(),indices);
        for (auto position : validation::sibling_positions(indices,nodes_.size())) out.insert(position,nodes_[position]);
        return out;
    }
    static digest recommit(const std::vector<digest>& leaves,const decommitment& opening) {
        if (leaves.size()!=opening.known_index().size()) throw std::runtime_error("Poseidon leaf count mismatch");
        std::unordered_map<size_t,poseidon_field> known;
        const auto offset=opening.size()/2;
        for (size_t i=0;i<leaves.size();++i) known.emplace(offset+opening.known_index()[i],poseidon_digest_field(leaves[i]));
        for (const auto& [position,value] : opening.nodes()) known.emplace(position,poseidon_digest_field(value));
        for (size_t position=offset;position-->0;) {
            const auto a=known.find(2*position+1),b=known.find(2*position+2);
            if (a!=known.end() && b!=known.end()) known[position]=poseidon1<poseidon_field>::compress(a->second,b->second);
        }
        if (!known.contains(0)) throw std::runtime_error("Incomplete Poseidon opening");
        return poseidon_digest(known.at(0));
    }
};

inline std::vector<uint32_t> poseidon_sample(const poseidon_field& state, uint32_t n,uint32_t q) {
    if (!q || q>=n) throw std::runtime_error("Invalid Poseidon sample dimensions");
    std::vector<uint32_t> candidates(n),out;
    std::iota(candidates.begin(),candidates.end(),0u);
    for (uint32_t i=0;i<q;++i) {
        const auto h=poseidon_hash(poseidon1_domain::sample,{state,poseidon_field{i}});
        const auto index=mpz_fdiv_ui(h.data().get_mpz_t(),n-i);
        out.push_back(candidates[index]); candidates[index]=candidates[n-i-1];
    }
    std::ranges::sort(out); return out;
}
} // namespace ligero::core::hybrid
