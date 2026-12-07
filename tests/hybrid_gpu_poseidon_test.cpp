#include <ligetron/core/hybrid/detail/gpu_poseidon.hpp>
#include <ligetron/core/hybrid/poseidon_protocol.hpp>

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cmath>
#include <filesystem>
#include <iostream>
#include <numeric>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>
#include <gmpxx.h>

namespace h = ligero::core::hybrid;
namespace gp = h::detail::gpu_poseidon;
using Field = ligero::ff::bn254fr;
// Keep the original dense permutation independent of both optimized backends.
using Hash = h::poseidon1<Field,h::poseidon1_implementation::dense>;
using Domain = h::poseidon1_domain;
using Buffer = ligero::webgpu::buffer_view;
using Matrix = std::vector<std::vector<Field>>;

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
template<typename Action>
void require_rejected(Action action, const std::string& message) {
    try { action(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}

Field random_field(std::mt19937_64& random) {
    const std::array<uint64_t,4> limbs{random(),random(),random(),random()};
    Field result;
    result.import_limbs(std::span<const uint64_t>(limbs));
    result.reduce();
    return result;
}

Matrix boundary_matrix(size_t rows, size_t width, uint64_t seed) {
    std::mt19937_64 random(seed);
    const std::array<Field,7> boundaries{
        Field{0u}, Field{1u}, -Field{1u}, Field{"4294967295"},
        Field{"18446744073709551615"},
        Field{"340282366920938463463374607431768211455"},
        Field{"6277101735386680763835789423207666416102355444464034512895"}};
    Matrix result(rows,std::vector<Field>(width));
    for (size_t row=0;row<rows;++row) for (size_t column=0;column<width;++column) {
        const size_t selection=(row*5+column+seed)%9;
        result[row][column]=selection<boundaries.size() ? boundaries[selection] : random_field(random);
    }
    return result;
}

std::vector<uint32_t> words(const Matrix& matrix, size_t width) {
    std::vector<uint32_t> result(matrix.size()*width*8);
    for(size_t row=0;row<matrix.size();++row) {
        require(matrix[row].size()==width,"Test matrix row shape mismatch");
        for(size_t column=0;column<width;++column)
            matrix[row][column].export_limbs(result.begin()+(row*width+column)*8,8);
    }
    return result;
}

std::vector<Buffer> upload(ligero::webgpu_context& gpu,const Matrix& matrix,size_t width,bool fragmented=false) {
    const auto encoded=words(matrix,width);
    const size_t row_bytes=width*32;
    std::vector<Buffer> rows;
    if(matrix.empty()) return rows;
    if(fragmented) {
        for(size_t row=0;row<matrix.size();++row) {
            auto storage=gpu.make_device_buffer(row_bytes);
            gpu.write_buffer(storage,encoded.data()+row*width*8,width*8);
            rows.push_back(std::move(storage));
        }
    } else {
        auto storage=gpu.make_device_buffer(encoded.size()*sizeof(uint32_t));
        gpu.write_buffer(storage,encoded.data(),encoded.size());
        for(size_t row=0;row<matrix.size();++row)
            rows.push_back(storage.slice_bytes(row*row_bytes,row_bytes));
    }
    return rows;
}

std::vector<h::digest> cpu_leaves(const Matrix& matrix,size_t width) {
    std::vector<h::digest> leaves(width);
    h::poseidon_parallel(width,[&](size_t begin,size_t end) {
        for(size_t column=begin;column<end;++column) {
            Hash::sponge hash(Domain::column);
            for(const auto& row:matrix) hash.absorb(row[column]);
            leaves[column]=h::poseidon_digest(hash.finish());
        }
    });
    return leaves;
}

std::vector<h::digest> cpu_nodes(const std::vector<h::digest>& leaves) {
    std::vector<h::digest> nodes(2*leaves.size()-1);
    std::copy(leaves.begin(),leaves.end(),nodes.begin()+leaves.size()-1);
    for(size_t width=leaves.size()/2;width;width/=2) {
        const size_t start=width-1;
        h::poseidon_parallel(width,[&](size_t begin,size_t end) {
            for(size_t i=begin;i<end;++i) {
                const size_t parent=start+i;
                nodes[parent]=h::poseidon_digest(Hash::compress(
                    h::poseidon_digest_field(nodes[2*parent+1]),
                    h::poseidon_digest_field(nodes[2*parent+2])));
            }
        });
    }
    return nodes;
}

void check_result(const gp::result& result,const std::vector<h::digest>& leaves,const std::string& label) {
    const auto expected=cpu_nodes(leaves);
    require(result.nodes==expected,label+": GPU Merkle heap differs from CPU");
    require(result.root()==expected.front(),label+": GPU root mismatch");
    require(std::ranges::equal(result.leaves(),leaves),label+": GPU leaf readback mismatch");
    for(const auto& node:result.nodes) (void)h::poseidon_digest_field(node);
    h::poseidon_tree reference;
    reference.assign(leaves);
    require(reference.root()==result.root(),label+": independent CPU tree mismatch");
    std::vector<std::vector<uint32_t>> index_sets{{0},{uint32_t(leaves.size()-1)},
        {0,uint32_t(leaves.size()/2),uint32_t(leaves.size()-1)}};
    if(leaves.size()<=64) {
        std::vector<uint32_t> all(leaves.size());
        std::iota(all.begin(),all.end(),0u);
        index_sets.push_back(std::move(all));
    }
    for(auto indices:index_sets) {
        std::ranges::sort(indices);
        indices.erase(std::unique(indices.begin(),indices.end()),indices.end());
        const auto actual=result.decommit(indices),expected_opening=reference.decommit(indices);
        require(actual.size()==expected_opening.size() &&
                actual.known_index()==expected_opening.known_index() &&
                actual.nodes()==expected_opening.nodes(),label+": GPU tree decommitment mismatch");
        std::vector<h::digest> opened;
        for(auto index:indices) opened.push_back(leaves[index]);
        require(h::poseidon_tree::recommit(opened,actual)==result.root(),label+": opening did not reconstruct root");
    }
}

// The raw multiplier supports all 256-bit operands, including values above p.
// Check this FULL range and REDC's entire T<pR contract independently
// of the Poseidon permutation and canonical-input fused-dot tests.
using WideWords=std::array<uint32_t,16>;
static_assert(sizeof(WideWords)==64);
WideWords pack_wide(const mpz_class& value) {
    require(value>=0 && mpz_sizeinbase(value.get_mpz_t(),2)<=512,"Reference integer exceeds 512 bits");
    WideWords out{};size_t count=0;
    mpz_export(out.data(),&count,-1,sizeof(uint32_t),0,0,value.get_mpz_t());
    return out;
}
mpz_class random_wide_integer(std::mt19937_64& random,size_t count) {
    std::array<uint64_t,8> words{};
    for(size_t i=0;i<count;++i) words[i]=random();
    mpz_class result;mpz_import(result.get_mpz_t(),count,-1,sizeof(uint64_t),0,0,words.data());
    return result;
}
struct ArithmeticCases {std::vector<WideWords> input,expected;};
ArithmeticCases wide_product_cases(const mpz_class& radix) {
    std::vector<mpz_class> bounds{mpz_class{0},mpz_class{1},mpz_class{radix-1},mpz_class{radix-2}};
    for(unsigned bit:{16u,32u,64u,96u,128u,192u,224u}) bounds.push_back((mpz_class{1}<<bit)-1);
    ArithmeticCases cases;
    auto add=[&](const mpz_class& a,const mpz_class& b) {
        WideWords encoded{};auto aw=pack_wide(a),bw=pack_wide(b);
        std::copy_n(aw.begin(),8,encoded.begin());std::copy_n(bw.begin(),8,encoded.begin()+8);
        cases.input.push_back(encoded);cases.expected.push_back(pack_wide(mpz_class{a*b}));
    };
    for(const auto& a:bounds) for(const auto& b:bounds) add(a,b);
    std::mt19937_64 random(0x46554c4c323536ULL);
    for(size_t i=0;i<1025;++i) add(random_wide_integer(random,4),random_wide_integer(random,4));
    return cases;
}
ArithmeticCases wide_reduction_cases(const mpz_class& modulus,const mpz_class& radix) {
    const mpz_class limit=modulus*radix;
    mpz_class inverse;require(mpz_invert(inverse.get_mpz_t(),radix.get_mpz_t(),modulus.get_mpz_t())!=0,"No inverse radix");
    std::vector<mpz_class> bounds{mpz_class{0},mpz_class{1},mpz_class{modulus-1},modulus,mpz_class{modulus+1},
        mpz_class{radix-1},radix,mpz_class{radix+1},mpz_class{limit-2},mpz_class{limit-1},mpz_class{(modulus-1)*radix}};
    for(unsigned length=1;length<=5;++length) bounds.push_back(length*(modulus-1)*(modulus-1));
    for(unsigned bit=1;bit<509;++bit) bounds.push_back((mpz_class{1}<<bit)-1);
    ArithmeticCases cases;
    auto add=[&](const mpz_class& value) {
        require(value>=0 && value<limit,"REDC reference outside T<pR");
        cases.input.push_back(pack_wide(value));cases.expected.push_back(pack_wide(mpz_class{(value*inverse)%modulus}));
    };
    for(const auto& value:bounds) add(value);
    std::mt19937_64 random(0x46554c4c52454443ULL);
    for(size_t i=0;i<1025;++i) add(mpz_class{random_wide_integer(random,8)%limit});
    return cases;
}
void check_arithmetic_cases(ligero::webgpu_context& gpu,WGPUComputePipeline pipeline,WGPUBindGroupLayout layout,
           const ArithmeticCases& cases,uint32_t mode) {
    auto input=gpu.make_device_buffer(cases.input.size()*sizeof(WideWords));
    auto output=gpu.make_device_buffer(cases.input.size()*sizeof(WideWords));
    auto uniform=gpu.make_uniform_buffer(32);
    gpu.write_buffer(input,cases.input.data(),cases.input.size());
    const std::array<uint32_t,8> params{uint32_t(cases.input.size()),mode,0,0,0,0,0,0};
    gpu.write_buffer(uniform,params.data(),params.size());
    const std::array<WGPUBindGroupEntry,3> entries{{
        {.binding=0,.buffer=input.get(),.size=input.size()},
        {.binding=1,.buffer=output.get(),.size=output.size()},
        {.binding=2,.buffer=uniform.get(),.size=uniform.size()}}};
    WGPUBindGroupDescriptor desc{.layout=layout,.entryCount=entries.size(),.entries=entries.data()};
    ligero::webgpu::buffer_binding binding(wgpuDeviceCreateBindGroup(gpu.device(),&desc),{input,output,uniform});
    auto encoder=wgpuDeviceCreateCommandEncoder(gpu.device(),nullptr);
    auto pass=wgpuCommandEncoderBeginComputePass(encoder,nullptr);
    wgpuComputePassEncoderSetPipeline(pass,pipeline);
    wgpuComputePassEncoderSetBindGroup(pass,0,binding.get(),0,nullptr);
    wgpuComputePassEncoderDispatchWorkgroups(pass,uint32_t((cases.input.size()+63)/64),1,1);
    wgpuComputePassEncoderEnd(pass);wgpuComputePassEncoderRelease(pass);
    auto command=wgpuCommandEncoderFinish(encoder,nullptr);wgpuCommandEncoderRelease(encoder);
    gpu.submit(command);gpu.device_synchronize();
    const auto actual=gpu.copy_to_host<uint32_t>(output);
    for(size_t i=0;i<cases.expected.size();++i)
        require(std::equal(cases.expected[i].begin(),cases.expected[i].end(),actual.begin()+16*i),
            "GPU arithmetic mismatch: mode="+std::to_string(mode)+" case="+std::to_string(i));
}

void check_full_width_arithmetic(ligero::webgpu_context& gpu,const std::filesystem::path& shaders) {
    const mpz_class radix=mpz_class{1}<<256;
    const mpz_class modulus=Field::modulus();
    const auto products=wide_product_cases(radix),reductions=wide_reduction_cases(modulus,radix);
    ligero::util::resource_ptr<std::remove_pointer_t<WGPUShaderModule>> shader(
        ligero::webgpu::load_shader(gpu.device(),shaders/"hybrid_poseidon.wgsl"),wgpuShaderModuleRelease);
    WGPUComputePipelineDescriptor desc{.label={"Full-width GPU arithmetic validation",WGPU_STRLEN},
        .compute={.module=shader.get(),.entryPoint={"poseidon_arithmetic_boundary_test",WGPU_STRLEN}}};
    auto pipeline=ligero::webgpu::make_compute_pipeline(gpu.device(),&desc);
    ligero::util::resource_ptr<ligero::webgpu::bindgroup_layout> layout(
        wgpuComputePipelineGetBindGroupLayout(pipeline.get(),0),wgpuBindGroupLayoutRelease);
    check_arithmetic_cases(gpu,pipeline.get(),layout.get(),products,0);
    check_arithmetic_cases(gpu,pipeline.get(),layout.get(),reductions,1);
    std::cout<<"GPU full-width arithmetic passed: "<<products.input.size()<<" raw 256x256 products, "
             <<reductions.input.size()<<" full-range REDC cases, including all-ones and T=pR-1"<<std::endl;
}

// Compare the fused GPU reduction directly with independent prime-field
// arithmetic. Inputs are raw integers below p, not converted Montgomery
// representatives, so all-(p-1) tests attain the helper's maximum input range.
void check_fused_dots(ligero::webgpu_context& gpu,const std::filesystem::path& shaders) {
    const std::array<Field,8> boundaries{
        Field{0u},Field{1u},-Field{1u},-Field{2u},Field{"4294967295"},
        Field{"18446744073709551615"},Field{"340282366920938463463374607431768211455"},
        Field{"6277101735386680763835789423207666416102355444464034512895"}};
    Matrix cases;
    // Repeated pairs cover zero, one, p-1, the worst-case five-product sum,
    // and sums crossing the 256-bit low/high boundary (e.g. 2^128-1 squared).
    for(const auto& left:boundaries) for(const auto& right:boundaries) {
        std::vector<Field> record;
        for(size_t term=0;term<5;++term) {record.push_back(left);record.push_back(right);}
        cases.push_back(std::move(record));
    }
    std::mt19937_64 random(0x646f742d63617272ULL);
    // 193 records also exercise an incomplete final 64-invocation workgroup.
    for(size_t index=0;index<129;++index) {
        std::vector<Field> record;
        for(size_t term=0;term<10;++term) record.push_back(random_field(random));
        cases.push_back(std::move(record));
    }
    const auto encoded=words(cases,10);
    auto input=gpu.make_device_buffer(encoded.size()*sizeof(uint32_t));
    auto output=gpu.make_device_buffer(cases.size()*32);
    auto uniform=gpu.make_uniform_buffer(32);
    gpu.write_buffer(input,encoded.data(),encoded.size());
    ligero::util::resource_ptr<std::remove_pointer_t<WGPUShaderModule>> shader(
        ligero::webgpu::load_shader(gpu.device(),shaders/"hybrid_poseidon.wgsl"),wgpuShaderModuleRelease);
    WGPUComputePipelineDescriptor pipeline_desc{
        .label={"Poseidon fused dot property test",WGPU_STRLEN},
        .compute={.module=shader.get(),.entryPoint={"poseidon_dot_property_test",WGPU_STRLEN}}};
    auto pipeline=ligero::webgpu::make_compute_pipeline(gpu.device(),&pipeline_desc);
    ligero::util::resource_ptr<ligero::webgpu::bindgroup_layout> layout(
        wgpuComputePipelineGetBindGroupLayout(pipeline.get(),0),wgpuBindGroupLayoutRelease);
    const std::array<WGPUBindGroupEntry,3> entries{{
        {.binding=0,.buffer=input.get(),.size=input.size()},
        {.binding=1,.buffer=output.get(),.size=output.size()},
        {.binding=2,.buffer=uniform.get(),.size=uniform.size()}}};
    WGPUBindGroupDescriptor binding_desc{
        .layout=layout.get(),.entryCount=entries.size(),.entries=entries.data()};
    ligero::webgpu::buffer_binding binding(
        wgpuDeviceCreateBindGroup(gpu.device(),&binding_desc),{input,output,uniform});
    Field radix{1u},inverse_radix;
    for(size_t bit=0;bit<256;++bit) radix+=radix;
    Field::inv(inverse_radix,radix);
    require(radix*inverse_radix==Field{1u},"Invalid independent Montgomery reference radix");
    for(uint32_t length=1;length<=5;++length) {
        const std::array<uint32_t,8> parameters{uint32_t(cases.size()),length,0,0,0,0,0,0};
        gpu.write_buffer(uniform,parameters.data(),parameters.size());
        auto encoder=wgpuDeviceCreateCommandEncoder(gpu.device(),nullptr);
        auto pass=wgpuCommandEncoderBeginComputePass(encoder,nullptr);
        wgpuComputePassEncoderSetPipeline(pass,pipeline.get());
        wgpuComputePassEncoderSetBindGroup(pass,0,binding.get(),0,nullptr);
        wgpuComputePassEncoderDispatchWorkgroups(pass,uint32_t((cases.size()+63)/64),1,1);
        wgpuComputePassEncoderEnd(pass);
        wgpuComputePassEncoderRelease(pass);
        auto command=wgpuCommandEncoderFinish(encoder,nullptr);
        wgpuCommandEncoderRelease(encoder);
        gpu.submit(command);
        gpu.device_synchronize();
        const auto actual=gpu.copy_to_host<uint32_t>(output);
        for(size_t index=0;index<cases.size();++index) {
            Field expected{0u};
            for(size_t term=0;term<length;++term)
                expected+=cases[index][2*term]*cases[index][2*term+1];
            expected*=inverse_radix;
            std::array<uint32_t,8> expected_words{};
            expected.export_limbs(expected_words.begin(),expected_words.size());
            require(std::equal(expected_words.begin(),expected_words.end(),actual.begin()+8*index),
                "Fused GPU dot differs from independent field arithmetic: length="+
                std::to_string(length)+" case="+std::to_string(index));
        }
    }
    std::cout<<"GPU fused Montgomery dots passed: 965 boundary/random checks, lengths 1-5"<<std::endl;
}

void check_goldens(ligero::webgpu_context& gpu,gp::program& program) {
    const std::array<size_t,8> lengths{0,1,2,3,4,5,8,9};
    const std::array<const char*,8> expected{
        "3189645452812951134069552416917193831410511274589113047219771909643335134806",
        "21169037413304632398966959491321621298235277855892150056496254524308960751902",
        "581067247392861152672980179895940721482083395162192182675803644207201428400",
        "15470150950222797689349890821288386250514600014963524354695550747016517821447",
        "5212417509962418109291736311432358407379997406827676175152691381596136278229",
        "11539400990123442684835801226803412552228799727111654702113060233602829193615",
        "17499887527414235750801796978907933423738540674647928887905438697496432346265",
        "10201698380742741950509639979548510702322808269609505949403416579829437799879"};
    for(size_t i=0;i<lengths.size();++i) {
        Matrix matrix(lengths[i],std::vector<Field>(8));
        for(size_t row=0;row<matrix.size();++row)
            for(auto& value:matrix[row]) value=static_cast<uint64_t>(row+1);
        const auto buffers=upload(gpu,matrix,8);
        const auto result=program.commit(buffers,8);
        const auto golden=h::poseidon_digest(Field{expected[i]});
        require(std::ranges::all_of(result.leaves(),[&](const auto& leaf){return leaf==golden;}),
                "GPU column Go/native golden vector failed at length "+std::to_string(lengths[i]));
        check_result(result,std::vector<h::digest>(8,golden),"Golden "+std::to_string(lengths[i]));
    }
    const std::vector<h::digest> leaves{h::poseidon_digest(Field{1u}),h::poseidon_digest(Field{2u})};
    const auto result=program.build_tree(leaves);
    require(result.root()==h::poseidon_digest(Field{
        "9261495646986707980354368589123317880052041906801246245048089508975593163568"}),
        "GPU Merkle compression golden vector failed (compression must not add sponge padding)");
    check_result(result,leaves,"Direct compression golden");
    std::cout<<"GPU Poseidon Go/native golden vectors passed"<<std::endl;
}

void check_matrix(ligero::webgpu_context& gpu,gp::program& program,size_t count,size_t width,uint64_t seed,
                  bool fragmented=false) {
    const auto matrix=boundary_matrix(count,width,seed);
    const auto buffers=upload(gpu,matrix,width,fragmented);
    const auto started=std::chrono::steady_clock::now();
    const auto result=program.commit(buffers,width);
    check_result(result,cpu_leaves(matrix,width),"Matrix "+std::to_string(count)+"x"+std::to_string(width));
    std::cout<<"GPU Poseidon matched CPU: rows="<<count<<" columns="<<width
             <<" fragmented="<<fragmented<<" test_seconds="
             <<std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count()<<std::endl;
}

void check_reuse(ligero::webgpu_context& gpu,gp::program& program) {
    constexpr size_t count=17,width=64;
    const auto first=boundary_matrix(count,width,0x111);
    auto buffers=upload(gpu,first,width,true);
    const auto previous=program.commit(buffers,width);
    const auto fresh=boundary_matrix(count,width,0x222);
    const auto encoded=words(fresh,width);
    for(size_t row=0;row<count;++row)
        gpu.write_buffer(buffers[row],encoded.data()+row*width*8,width*8);
    const auto result=program.commit(buffers,width);
    check_result(result,cpu_leaves(fresh,width),"Reused GPU input and workspace");
    require(previous.root()!=result.root(),"Changed GPU witness reused a stale commitment");
    const auto repeated=program.commit(buffers,width);
    require(repeated.nodes==result.nodes,"Identical GPU witness was not deterministic");
    std::cout<<"GPU Poseidon input overwrite and workspace reuse passed"<<std::endl;
}

void check_tree_cutoffs(ligero::webgpu_context& gpu,const std::filesystem::path& shaders,
                        gp::kernel_variant variant) {
    constexpr size_t width=64;
    const auto values=boundary_matrix(1,width,0x637075746f70);
    std::vector<h::digest> leaves;
    for(const auto& value:values.front()) leaves.push_back(h::poseidon_digest(value));
    // Zero retains the complete GPU tree. Non-powers of two exercise the
    // cutoff comparison between levels; values >=width/2 put all parents on CPU.
    for(size_t cutoff:{0u,1u,3u,4u,7u,8u,16u,32u,64u,128u}) {
        gp::program mixed(gpu,shaders,16,variant,cutoff);
        const auto result=mixed.build_tree(leaves);
        check_result(result,leaves,"Mixed CPU/GPU tree cutoff "+std::to_string(cutoff));
        const size_t top_width=std::bit_floor(std::min(cutoff,width/2));
        const size_t expected_nodes=top_width ? 2*top_width-1 : 0;
        require(result.cpu_top_nodes==expected_nodes,"CPU/GPU tree cutoff selected wrong parent count");
        require(result.gpu_tree_seconds>=0 && result.cpu_top_seconds>=0,
                "Mixed tree timing contains a negative duration");
        require(std::abs(result.tree_seconds-result.gpu_tree_seconds-result.cpu_top_seconds)<1e-9,
                "Mixed tree timings double-count or omit a compute phase");
        std::cout<<"CPU/GPU Merkle cutoff="<<cutoff<<" CPU parent nodes="<<result.cpu_top_nodes
                 <<" matched all CPU nodes and openings"<<std::endl;
    }
}
} // namespace

int main(int argc,char** argv) {
    try {
        require(argc<=6,"Usage: hybrid_gpu_poseidon_test [SHADER_DIRECTORY] [--quick] [--cooperative|--sparse] [--cpu-top N]");
        auto shaders=std::filesystem::path(PROJECT_ROOT_DIR)/"shader";
        bool quick=false,have_path=false,have_variant=false,have_cutoff=false;
        size_t cpu_top_threshold=0;
        auto variant=gp::kernel_variant::scalar;
        for(int index=1;index<argc;++index) {
            const std::string argument=argv[index];
            if(argument=="--quick") quick=true;
            else if(argument=="--cpu-top") {
                require(!have_cutoff && index+1<argc,"--cpu-top requires one unsigned integer");
                const std::string value=argv[++index];
                require(!value.empty() && std::ranges::all_of(value,[](char c){return c>='0' && c<='9';}),
                        "--cpu-top requires one unsigned integer");
                cpu_top_threshold=std::stoull(value);have_cutoff=true;
            }
            else if(argument=="--cooperative" || argument=="--sparse") {
                require(!have_variant,"Choose only one GPU Poseidon kernel variant");
                variant=argument=="--cooperative" ? gp::kernel_variant::cooperative : gp::kernel_variant::sparse;
                have_variant=true;
            }
            else {
                require(!argument.starts_with("--") && !have_path,"Unknown GPU Poseidon test option");
                shaders=argument;have_path=true;
            }
        }
        std::cout<<"GPU Poseidon differential test variant="
                 <<(variant==gp::kernel_variant::cooperative ? "cooperative" :
                    variant==gp::kernel_variant::sparse ? "sparse" : "scalar")
                 <<" cpu_top="<<cpu_top_threshold<<std::endl;
        ligero::webgpu_context gpu;
        gpu.webgpu_init(4096,shaders);
        check_full_width_arithmetic(gpu,shaders);
        check_fused_dots(gpu,shaders);
        gp::program program(gpu,shaders,16,variant,cpu_top_threshold);
        check_goldens(gpu,program);
        for(size_t rows:{1u,2u,3u,4u,5u,10u,17u,64u,916u}) {
            if(quick && rows>=64) continue;
            check_matrix(gpu,program,rows,64,0x706f736569646f6eULL+rows);
        }
        for(size_t width:{1u,2u,32u,128u}) check_matrix(gpu,program,5,width,0x123400+width);
        check_reuse(gpu,program);
        // Uneven tiles split rate-four sponge blocks. The resumed state must
        // retain the global row position rather than restart padding per tile.
        for(size_t tile_rows:{1u,3u,5u,17u}) {
            gp::program split(gpu,shaders,tile_rows,variant,cpu_top_threshold);
            check_matrix(gpu,split,34,32,0x74696c65+tile_rows);
        }
        check_tree_cutoffs(gpu,shaders,variant);
        if(!quick) check_matrix(gpu,program,10,16384,0x4d344d6178);
        const auto small=upload(gpu,boundary_matrix(1,8,1),8);
        require_rejected([&]{program.commit(small,0);},"Zero-width GPU commitment accepted");
        require_rejected([&]{program.commit(small,3);},"Non-power-of-two GPU commitment accepted");
        require_rejected([&]{program.commit(small,16);},"Wrong GPU row size accepted");
        require_rejected([&]{program.build_tree(std::vector<h::digest>{});},"Empty GPU Merkle tree accepted");
        require_rejected([&]{program.build_tree(std::vector<h::digest>(3));},"Non-power-of-two GPU Merkle tree accepted");
        require_rejected([&]{gp::program invalid(gpu,shaders,0,variant,cpu_top_threshold);},"Zero-sized GPU hash tile accepted");
        std::cout<<"GPU Poseidon column/Merkle differential tests passed"<<std::endl;
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<error.what()<<'\n';
        return 1;
    }
}
