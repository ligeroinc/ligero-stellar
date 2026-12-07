#pragma once

#include <algorithm>
#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <limits>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/core/wire_manager.hpp>
#include <ligetron/ff/bn254fr.hpp>

namespace ligero::core::hybrid {

// LCIR0002 contains only fixed topology and coefficients. Public wire values
// and all private/intermediate values are invocation inputs, never setup data.
class arithmetic_circuit {
    struct reader {
        std::span<const uint8_t> bytes;
        size_t offset = 0;
        std::span<const uint8_t> take(size_t count) {
            if (count > bytes.size()-offset) throw std::runtime_error("Truncated arithmetic circuit");
            const auto out = bytes.subspan(offset,count); offset += count; return out;
        }
        uint8_t u8() { return take(1)[0]; }
        uint32_t u32() {
            auto b=take(4);
            return uint32_t(b[0]) | (uint32_t(b[1])<<8) | (uint32_t(b[2])<<16) | (uint32_t(b[3])<<24);
        }
    };
    std::vector<uint32_t> references_, public_wires_;
    size_t operations_offset_ = 0;

    static void magic(reader& input,const char* expected) {
        auto actual=input.take(8);
        if (!std::equal(actual.begin(),actual.end(),expected)) throw std::runtime_error("Wrong arithmetic format/version");
    }
    void reference(uint32_t id) {
        if (id>=wire_count || references_[id]==UINT32_MAX) throw std::runtime_error("Invalid arithmetic wire reference");
        ++references_[id];
    }
public:
    static constexpr uint64_t maximum_file_bytes=uint64_t{1}<<30;
    static constexpr uint32_t maximum_wires=16'000'000, maximum_operations=32'000'000;
    static constexpr uint32_t maximum_public_inputs=1024;
    std::vector<uint8_t> encoded;
    uint32_t wire_count=0, operation_count=0;
    uint64_t linear_equations=0, quadratic_equations=0;

    static std::vector<uint8_t> read_file(const std::filesystem::path& path) {
        std::ifstream input(path,std::ios::binary|std::ios::ate);
        if (!input || input.tellg()<0 || uint64_t(input.tellg())>maximum_file_bytes)
            throw std::runtime_error("Missing or oversized arithmetic input: "+path.string());
        std::vector<uint8_t> bytes(static_cast<size_t>(input.tellg())); input.seekg(0);
        input.read(reinterpret_cast<char*>(bytes.data()),bytes.size());
        if (!input) throw std::runtime_error("Cannot read arithmetic input: "+path.string());
        return bytes;
    }
    static void canonical(std::span<const uint8_t> bytes) {
        if (bytes.size()!=32) throw std::runtime_error("Arithmetic scalar needs 32 bytes");
        static constexpr std::array<uint8_t,32> modulus={0x01,0x00,0x00,0xf0,0x93,0xf5,0xe1,0x43,0x91,0x70,0xb9,0x79,0x48,0xe8,0x33,0x28,0x5d,0x58,0x81,0x81,0xb6,0x45,0x50,0xb8,0x29,0xa0,0x31,0xe1,0x72,0x4e,0x64,0x30};
        for (size_t i=32;i-->0;) {
            if (bytes[i]<modulus[i]) return;
            if (bytes[i]>modulus[i]) break;
        }
        throw std::runtime_error("Noncanonical arithmetic scalar");
    }
    static ff::bn254fr scalar(std::span<const uint8_t> bytes) {
        std::array<uint32_t,8> limbs{};
        for (size_t i=0;i<32;++i) limbs[i/4] |= uint32_t(bytes[i])<<(8*(i%4));
        ff::bn254fr value; value.import_limbs(limbs); return value;
    }
    static std::vector<field_limbs> public_values(const std::vector<std::string>& values) {
        std::vector<field_limbs> out; out.reserve(values.size());
        for (const auto& text : values) {
            if (text.empty() || text.size()>78 || (text.size()>1 && text[0]=='0') ||
                !std::all_of(text.begin(),text.end(),[](char c){return c>='0' && c<='9';}))
                throw std::runtime_error("Public arithmetic input must be a canonical decimal scalar");
            mpz_class integer;
            if (integer.set_str(text,10)!=0 || integer>=ff::bn254fr::modulus())
                throw std::runtime_error("Public arithmetic input is outside BN254 Fr");
            out.push_back(ff::bn254fr{integer,false}.export_limbs());
        }
        return out;
    }
    explicit arithmetic_circuit(const std::filesystem::path& path) : encoded(read_file(path)) {
        reader input{encoded}; magic(input,"LCIR0002");
        if (input.u32()!=4) throw std::runtime_error("Hybrid arithmetic circuits require BN254 Fr");
        wire_count=input.u32(); operation_count=input.u32(); const auto count=input.u32();
        if (!wire_count || wire_count>maximum_wires || !operation_count || operation_count>maximum_operations ||
            !count || count>maximum_public_inputs || count>wire_count)
            throw std::runtime_error("Invalid arithmetic circuit dimensions");
        references_.resize(wire_count); public_wires_.reserve(count);
        std::vector<bool> seen(wire_count);
        for (uint32_t i=0;i<count;++i) {
            const auto id=input.u32(); reference(id);
            if (seen[id]) throw std::runtime_error("Duplicate public arithmetic wire");
            seen[id]=true; public_wires_.push_back(id);
        }
        operations_offset_=input.offset;
        for (uint32_t i=0;i<operation_count;++i) {
            const auto op=input.u8();
            if (op==1) {
                ++linear_equations; const auto terms=input.u32();
                if (input.bytes.size()-input.offset<32 || terms>(input.bytes.size()-input.offset-32)/36)
                    throw std::runtime_error("Oversized arithmetic linear relation");
                canonical(input.take(32));
                for (uint32_t j=0;j<terms;++j) { reference(input.u32()); canonical(input.take(32)); }
            } else if (op==2) {
                ++quadratic_equations; reference(input.u32()); reference(input.u32()); reference(input.u32());
            } else throw std::runtime_error("Unknown arithmetic operation");
        }
        if (input.offset!=encoded.size()) throw std::runtime_error("Trailing arithmetic circuit data");
        // Reject unused secret cells rather than silently accepting unaudited
        // extra witness data in a supposedly fixed topology.
        if (std::ranges::find(references_,uint32_t{0})!=references_.end())
            throw std::runtime_error("Unreferenced arithmetic wire");
        linear_equations+=count;
    }
    size_t public_count() const { return public_wires_.size(); }
    size_t storage_bytes() const { return encoded.capacity()+references_.capacity()*4+public_wires_.capacity()*4; }
    std::vector<uint8_t> read_witness(const std::filesystem::path& path,
                                    const std::vector<field_limbs>& public_inputs) const {
        if (public_inputs.size()!=public_count()) throw std::runtime_error("Wrong arithmetic public input count");
        auto bytes=read_file(path); reader input{bytes}; magic(input,"LWIT0001");
        if (input.u32()!=4 || input.u32()!=wire_count || bytes.size()!=16+uint64_t(wire_count)*32)
            throw std::runtime_error("Arithmetic witness dimensions or field mismatch");
        while (input.offset<bytes.size()) canonical(input.take(32));
        for (size_t i=0;i<public_count();++i) {
            const auto value=scalar(std::span(bytes).subspan(16+size_t(public_wires_[i])*32,32));
            if (value.export_limbs()!=public_inputs[i]) throw std::runtime_error("Witness differs from requested public input");
        }
        return bytes;
    }
    template<class Manager>
    void run(Manager& manager,std::span<const uint8_t> witness,bool extraction) const {
        if (!extraction && witness.size()!=16+uint64_t(wire_count)*32)
            throw std::runtime_error("Arithmetic prover requires a validated witness");
        auto& policy=manager.policy();
        // Resident Stage 1 already has the fixed coefficient matrix. Its
        // affine callbacks are no-ops, but wire lifetimes still determine the
        // exact chronological row layout and padding stream.
        const bool affine_randomness=[&] {
            if (extraction) return true;
            if constexpr (requires { policy.needs_affine_randomness(); })
                return policy.needs_affine_randomness();
            return true;
        }();
        std::vector<uint32_t> remaining=references_;
        std::vector<typename Manager::witness_wire_ptr> live(wire_count);
        auto get=[&](uint32_t id)->typename Manager::witness_wire& {
            if (!live[id]) {
                live[id]=manager.acquire_witness_wire();
                live[id]->data().val()=extraction ? ff::bn254fr{} : scalar(witness.subspan(16+size_t(id)*32,32));
            }
            return *live[id];
        };
        auto release=[&](uint32_t id) {
            if (!remaining[id]) throw std::logic_error("Arithmetic reference underflow");
            if (!--remaining[id]) live[id].reset();
        };
        // These first m relation exponents are fixed and have NO affine term.
        // The verifier subtracts sum_i r^(i+1)*public[i] from the instance sum.
        for (auto id : public_wires_) {
            if (affine_randomness) {
                auto weight=policy.derive_linear_randomness();
                policy.apply_randomness(get(id).data(),*weight,util::sign::positive());
            } else {
                (void)get(id);
            }
            release(id);
        }
        reader input{encoded,operations_offset_};
        for (uint32_t i=0;i<operation_count;++i) {
            const auto op=input.u8();
            if (op==1) {
                const auto count=input.u32();
                if (!affine_randomness) {
                    // Coefficients were checked for canonical encoding when
                    // loading LCIR. Consume their bytes without GMP imports.
                    input.take(32);
                    for (uint32_t j=0;j<count;++j) {
                        const auto id=input.u32();
                        (void)get(id);
                        input.take(32);
                        release(id);
                    }
                    continue;
                }
                auto weight=policy.derive_linear_randomness();
                typename Manager::wire_policy::instance_type constant;
                constant.val()=scalar(input.take(32));
                policy.apply_randomness(constant,*weight,util::sign::positive());
                for (uint32_t j=0;j<count;++j) {
                    const auto id=input.u32(); auto& wire=get(id);
                    auto scaled=policy.scale_randomness(*weight,scalar(input.take(32)));
                    policy.apply_randomness(wire.data(),*scaled,util::sign::positive());
                    release(id);
                }
            } else {
                const auto a=input.u32(),b=input.u32(),c=input.u32();
                auto& aa=get(a); auto& bb=get(b); auto& cc=get(c);
                manager.constrain_quadratic(cc,aa,bb);
                release(a); release(b); release(c);
            }
        }
        for (size_t i=0;i<remaining.size();++i)
            if (remaining[i] || live[i]) throw std::logic_error("Arithmetic references were not exhausted");
        manager.finalize();
    }
};

} // namespace ligero::core::hybrid
