#include <ligetron/core/hybrid/arithmetic_circuit.hpp>
#include <ligetron/core/hybrid/backend.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <bit>

namespace h=ligero::core::hybrid;
using F=ligero::ff::bn254fr;
using Manager=ligero::core::wire_manager<h::backend<F,h::stage::extract>>;

namespace {
void require(bool value,const char* message) { if (!value) throw std::runtime_error(message); }
void u32(std::vector<uint8_t>& out,uint32_t value) { for (unsigned i=0;i<4;++i) out.push_back(value>>(8*i)); }
void scalar(std::vector<uint8_t>& out,const F& value) { for (auto word:value.export_limbs()) u32(out,word); }
void write(const std::filesystem::path& path,const std::vector<uint8_t>& bytes) {
    std::ofstream file(path,std::ios::binary); file.write(reinterpret_cast<const char*>(bytes.data()),bytes.size());
    if (!file) throw std::runtime_error("fixture write failed");
}
std::vector<uint8_t> circuit() {
    std::vector<uint8_t> bytes{'L','C','I','R','0','0','0','2'};
    u32(bytes,4);u32(bytes,3);u32(bytes,3);u32(bytes,1);u32(bytes,0);
    // z-12=0 followed by two uses of x*y=z, exercising constrained copies.
    bytes.push_back(1);u32(bytes,1);scalar(bytes,-F{12u});u32(bytes,2);scalar(bytes,F{1u});
    for (unsigned i=0;i<2;++i) { bytes.push_back(2);u32(bytes,0);u32(bytes,1);u32(bytes,2); }
    return bytes;
}
std::vector<uint8_t> witness(uint32_t x,uint32_t y) {
    std::vector<uint8_t> bytes{'L','W','I','T','0','0','0','1'};
    u32(bytes,4);u32(bytes,3);scalar(bytes,F{x});scalar(bytes,F{y});scalar(bytes,F{12u});return bytes;
}
template<class Function> void rejects(Function function) {
    bool rejected=false;try { function(); } catch (const std::exception&) { rejected=true; }
    require(rejected,"malformed arithmetic input was accepted");
}
std::string extract(const h::arithmetic_circuit& circuit,const std::filesystem::path& path,
                    std::span<const uint8_t> witness={},bool dummy=true) {
    std::vector<uint32_t> layout;h::extraction_info info;
    {Manager manager(2u,4u,path,layout,info);circuit.run(manager,witness,dummy);}
    require(info.relation_rows==5,"unexpected public/IR/copy linear count");
    require(layout==std::vector<uint32_t>{3},"unexpected arithmetic layout");
    std::ifstream file(path);return {std::istreambuf_iterator<char>(file),{}};
}

// Use the production wire manager and padding generator, retaining every
// emitted row before GPU encoding. The reference policy deliberately lacks
// the fast-replay query, so it executes the original affine callback path.
struct ReplayRows {
    std::vector<uint32_t> layout;
    std::vector<std::vector<h::field_limbs>> rows;
    size_t derived=0,scaled=0;
};
class ReferenceReplayBackend : public ligero::core::preprocessing::backend_base<
    F,h::monomial<F>,h::monomial<F>,true> {
    using Base=ligero::core::preprocessing::backend_base<F,h::monomial<F>,h::monomial<F>,true>;
    ReplayRows& output_;
    size_t logical_,padded_;
    randomness_pool_type random_{512};
public:
    using randomness_type=h::monomial<F>;
    ReferenceReplayBackend(ReplayRows& output,size_t logical)
        : Base(std::array<unsigned char,32>{0x72,0x65,0x70,0x6c,0x61,0x79}),
          output_(output),logical_(logical),padded_(std::bit_ceil(logical+2)) {}
    size_t message_size() const noexcept override { return logical_; }
    size_t padded_message_size() const noexcept override { return padded_; }
    size_t codeword_size() const noexcept override { return padded_*4; }
    randomness_ptr derive_linear_randomness() override {
        ++output_.derived;return random_.acquire_resource();
    }
    randomness_ptr scale_randomness(const randomness_token_type&,const F&) override {
        ++output_.scaled;return random_.acquire_resource();
    }
    void apply_randomness(const instance_type&,const randomness_token_type&,ligero::util::sign) override {}
    void apply_randomness(witness_type&,const randomness_token_type&,ligero::util::sign) override {}
    void process_linear_witness_matrix_row(linear_witness_matrix_row& row) override {
        output_.layout.push_back(1);
        auto& values=output_.rows.emplace_back();
        for (const auto& value:row) values.push_back(value->val().export_limbs());
    }
    void process_quadratic_witness_matrix_rows(quadratic_witness_matrix_rows& rows) override {
        output_.layout.push_back(3);
        for (size_t component=0;component<3;++component) {
            auto& values=output_.rows.emplace_back();
            for (const auto& row:rows) values.push_back(row[component]->val().export_limbs());
        }
    }
    void process_code_mask(std::span<const witness_ptr>) override {}
    void process_linear_mask(std::span<const witness_ptr>) override {}
    void process_quadratic_mask(std::span<const witness_ptr>) override {}
    void shutdown() override {}
};
class FastReplayBackend : public ReferenceReplayBackend {
public:
    using ReferenceReplayBackend::ReferenceReplayBackend;
    bool needs_affine_randomness() const noexcept { return false; }
};
class CapturingReplayBackend : public ReferenceReplayBackend {
public:
    using ReferenceReplayBackend::ReferenceReplayBackend;
    bool needs_affine_randomness() const noexcept { return true; }
};
template<class Backend>
ReplayRows replay(const h::arithmetic_circuit& program,std::span<const uint8_t> witness,
                  size_t width,bool extraction=false) {
    ReplayRows output;
    {
        ligero::core::wire_manager<Backend> manager(output,width);
        program.run(manager,witness,extraction);
    }
    return output;
}
void check_replay(const h::arithmetic_circuit& program,std::span<const uint8_t> witness) {
    for (const size_t width:{1u,2u,5u,8u}) {
        const auto reference=replay<ReferenceReplayBackend>(program,witness,width);
        const auto fast=replay<FastReplayBackend>(program,witness,width);
        const auto capture=replay<CapturingReplayBackend>(program,witness,width);
        require(fast.layout==reference.layout && fast.rows==reference.rows,
                "fast replay changed chronological witness rows or random padding");
        require(capture.layout==reference.layout && capture.rows==reference.rows &&
                capture.derived==reference.derived && capture.scaled==reference.scaled,
                "matrix-capturing replay skipped affine work");
        require(fast.scaled==0 && reference.scaled>0 && fast.derived<reference.derived,
                "resident replay did not skip unused affine randomness");
        const auto dummy=replay<ReferenceReplayBackend>(program,{},width,true);
        const auto extract=replay<FastReplayBackend>(program,{},width,true);
        require(extract.layout==dummy.layout && extract.rows==dummy.rows &&
                extract.derived==dummy.derived && extract.scaled==dummy.scaled,
                "extraction incorrectly took the resident replay shortcut");
    }
}
std::vector<uint8_t> stress_circuit() {
    std::vector<uint8_t> bytes{'L','C','I','R','0','0','0','2'};
    constexpr uint32_t wires=19,rounds=7;
    u32(bytes,4);u32(bytes,wires);u32(bytes,2+rounds*2);u32(bytes,3);
    for (uint32_t id:{7u,0u,12u}) u32(bytes,id);
    // Empty affine equations must consume their constant without changing
    // wire order. Duplicate operands exercise constrained copies and aliases.
    bytes.push_back(1);u32(bytes,0);scalar(bytes,F{});
    for (uint32_t round=0;round<rounds;++round) {
        bytes.push_back(1);u32(bytes,9);scalar(bytes,-F{round+1});
        for (uint32_t term=0;term<9;++term) {
            u32(bytes,(round*3+term/2)%wires);
            scalar(bytes,term%3==0 ? F{} : term%3==1 ? -F{1u} : F{term+1});
        }
        bytes.push_back(2);u32(bytes,round);u32(bytes,round);u32(bytes,(round+1)%wires);
    }
    bytes.push_back(1);u32(bytes,wires);scalar(bytes,F{});
    for (uint32_t id=0;id<wires;++id) {u32(bytes,id);scalar(bytes,F{1u});}
    return bytes;
}
std::vector<uint8_t> stress_witness() {
    std::vector<uint8_t> bytes{'L','W','I','T','0','0','0','1'};
    u32(bytes,4);u32(bytes,19);
    // Distinct values make acquisition/release ordering visible in the rows.
    for (uint32_t id=0;id<19;++id) scalar(bytes,F{id*17+3});
    return bytes;
}
}

int main() {
    const auto root=std::filesystem::temp_directory_path()/
        ("ligetron-arithmetic-"+std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        std::filesystem::create_directory(root);
        const auto bytes=circuit();write(root/"circuit.lcir",bytes);
        h::arithmetic_circuit program(root/"circuit.lcir");
        require(program.public_count()==1 && program.linear_equations==2 && program.quadratic_equations==2,
                "wrong arithmetic metadata");
        write(root/"first.lwit",witness(3,4));write(root/"second.lwit",witness(6,2));
        const auto first=program.read_witness(root/"first.lwit",h::arithmetic_circuit::public_values({"3"}));
        const auto second=program.read_witness(root/"second.lwit",h::arithmetic_circuit::public_values({"6"}));
        check_replay(program,first);check_replay(program,second);
        write(root/"stress.lcir",stress_circuit());write(root/"stress.lwit",stress_witness());
        const h::arithmetic_circuit stress(root/"stress.lcir");
        const auto stress_values=stress.read_witness(root/"stress.lwit",
            h::arithmetic_circuit::public_values({"122","3","207"}));
        check_replay(stress,stress_values);
        rejects([&]{replay<FastReplayBackend>(program,std::span(first).first(first.size()-1),2);});
        const auto expected=extract(program,root/"dummy.tsv");
        require(extract(program,root/"first.tsv",first,false)==expected &&
                extract(program,root/"second.tsv",second,false)==expected,
                "new public/witness inputs changed fixed A");
        rejects([&]{program.read_witness(root/"first.lwit",h::arithmetic_circuit::public_values({"4"}));});
        for (const auto& bad : {std::string{"01"},std::string{"-1"},F::modulus().get_str()})
            rejects([&]{h::arithmetic_circuit::public_values({bad});});
        auto malformed=bytes;malformed.push_back(0);write(root/"bad.lcir",malformed);
        rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        malformed=bytes;malformed.resize(20);write(root/"bad.lcir",malformed);
        rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        malformed=bytes;malformed[24]=3;write(root/"bad.lcir",malformed);
        rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        // Fast replay skips scalar imports only after the loader has checked
        // every affine constant and coefficient, including terms with zero value.
        for (size_t offset:{size_t{33},size_t{69}}) {
            malformed=bytes;std::fill_n(malformed.begin()+offset,32,255);write(root/"bad.lcir",malformed);
            rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        }
        malformed=bytes;malformed[28]=3;write(root/"bad.lcir",malformed);
        rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        malformed=bytes;malformed[65]=3;write(root/"bad.lcir",malformed);
        rejects([&]{h::arithmetic_circuit bad(root/"bad.lcir");});
        malformed=witness(3,4);std::fill(malformed.begin()+16,malformed.begin()+48,255);write(root/"bad.lwit",malformed);
        rejects([&]{program.read_witness(root/"bad.lwit",h::arithmetic_circuit::public_values({"3"}));});
        std::filesystem::remove_all(root);
        std::cout<<"hybrid arithmetic parser/replay and fixed-A tests passed\n";return 0;
    } catch (const std::exception& error) {
        std::filesystem::remove_all(root);std::cerr<<error.what()<<'\n';return 1;
    }
}
