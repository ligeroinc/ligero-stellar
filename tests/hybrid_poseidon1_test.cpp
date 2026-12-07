#include <ligetron/core/hybrid/poseidon1.hpp>
#include <ligetron/ff/bn254fr.hpp>
#include <chrono>
#include <iostream>
#include <random>
#include <string>
#include <string_view>
#include <type_traits>

using F=ligero::ff::bn254fr;
using H=ligero::core::hybrid::poseidon1<F>;
using Dense=ligero::core::hybrid::poseidon1<F,ligero::core::hybrid::poseidon1_implementation::dense>;
using D=ligero::core::hybrid::poseidon1_domain;
using S=ligero::core::hybrid::poseidon1_detail::scalar;
static_assert(std::is_aggregate_v<S> && sizeof(S)==32);
static void require(bool ok,const char* what) {if(!ok) throw std::runtime_error(what);}
template<typename Error,typename Function>
static void require_throws(Function&& function,std::string_view message) {
    bool rejected=false;
    try {function();}
    catch(const Error& error) {require(error.what()==message,"Unexpected Poseidon rejection message");rejected=true;}
    require(rejected,"Invalid Poseidon operation accepted");
}
static F random_field(std::mt19937_64& random) {
    std::array<uint64_t,4> limbs{random(),random(),random(),random()};
    F value;value.import_limbs(std::span<const uint64_t>(limbs));value.reduce();return value;
}
// Import/export RAW canonical integers, deliberately without a Montgomery
// conversion. Repeated p-1 inputs then exercise the wide accumulator's bound.
static S raw_scalar(const F& value) {
    S result;value.export_limbs(std::span<uint64_t>(result.limbs));return result;
}
static F raw_field(const S& value) {
    mpz_class integer;
    mpz_import(integer.get_mpz_t(),value.limbs.size(),-1,sizeof(uint64_t),-1,0,value.limbs.data());
    require(integer<F::modulus(),"Noncanonical arithmetic result");
    F result;result.import_limbs(std::span<const uint64_t>(value.limbs));
    return result;
}
template<size_t N>
static void check_fused_dot(const std::array<F,5>& left,const std::array<F,5>& right,const F& inverse_radix) {
    std::array<S,5> a,b;
    F expected{};
    for(size_t i=0;i<5;++i) {
        a[i]=raw_scalar(left[i]);b[i]=raw_scalar(right[i]);
        if(i<N)expected+=left[i]*right[i];
    }
    expected*=inverse_radix;
    require(raw_field(S::fused_dot<N>(a.data(),b.data()))==expected,"Fused dot differs from independent field arithmetic");
}
static void check_fused_dot_lengths(const std::array<F,5>& left,const std::array<F,5>& right,const F& inverse_radix) {
    check_fused_dot<1>(left,right,inverse_radix);
    check_fused_dot<2>(left,right,inverse_radix);
    check_fused_dot<3>(left,right,inverse_radix);
    check_fused_dot<4>(left,right,inverse_radix);
    check_fused_dot<5>(left,right,inverse_radix);
}
template<typename Hash>
static void check_sponge_contract() {
    const auto one_words=F{1u}.export_limbs();
    const std::array<F,1> one{F{1u}};
    const auto one_hash=Dense::hash(D::column,one);
    std::array<uint32_t,9> wrong_length{};
    for(const size_t size:{size_t{0},size_t{7},size_t{9}}) {
        typename Hash::sponge sponge(D::column);
        require_throws<std::invalid_argument>([&]{sponge.absorb_limbs(std::span(wrong_length).first(size));},
                                             "Poseidon field requires eight uint32 limbs");
        sponge.absorb_limbs(one_words);
        require(sponge.finish()==one_hash,"Invalid-length absorption changed sponge state");
    }
    std::array<uint32_t,8> modulus{},max_words{};
    mpz_export(modulus.data(),nullptr,-1,sizeof(uint32_t),-1,0,F::modulus().get_mpz_t());
    auto modulus_plus_one=modulus;++modulus_plus_one[0];
    max_words.fill(~uint32_t{0});
    for(const auto& words:{modulus,modulus_plus_one,max_words}) {
        typename Hash::sponge sponge(D::column);
        require_throws<std::invalid_argument>([&]{sponge.absorb_limbs(words);},"Non-canonical Poseidon field limbs");
        sponge.absorb(F{1u});
        require(sponge.finish()==one_hash,"Noncanonical absorption changed sponge state");
    }
    typename Hash::sponge finished(D::column);
    finished.absorb(one);
    require(finished.finish()==one_hash,"Finalized sponge digest mismatch");
    require_throws<std::logic_error>([&]{finished.finish();},"Poseidon sponge already finalized");
    require_throws<std::logic_error>([&]{finished.absorb(F{1u});},"Poseidon sponge already finalized");
    require_throws<std::logic_error>([&]{finished.absorb(one);},"Poseidon sponge already finalized");
    require_throws<std::logic_error>([&]{finished.absorb_limbs(one_words);},"Poseidon sponge already finalized");
    // Finalization is checked before validating the supplied limb encoding.
    require_throws<std::logic_error>([&]{finished.absorb_limbs(modulus);},"Poseidon sponge already finalized");
}
int main(int argc,char**) {
    F radix{1u},inverse_radix;
    for(size_t bit=0;bit<256;++bit)radix+=radix;
    F::inv(inverse_radix,radix);
    require(radix*inverse_radix==F{1u},"Independent Montgomery radix inverse mismatch");
    const std::vector<F> boundaries{
        F{0u},F{1u},F{"21888242871839275222246405745257275088548364400416034343698204186575808495616"},
        F{"18446744073709551615"},F{"340282366920938463463374607431768211455"},
        F{"6277101735386680763835789423207666416102355444464034512895"}};
    for(const auto& a:boundaries) for(const auto& b:boundaries) {
        const auto sa=S::from_field(a),sb=S::from_field(b);
        require(S::multiply(sa,sb).to_field<F>()==a*b,"Boundary Montgomery multiplication mismatch");
        const auto cios=S::multiply_cios(sa,sb);
        raw_field(cios);
        require(cios.to_field<F>()==a*b,"Boundary CIOS multiplication mismatch");
        require(raw_field(S::multiply_cios(raw_scalar(a),raw_scalar(b)))==a*b*inverse_radix,"Boundary raw CIOS mismatch");
        require(S::add(sa,sb).to_field<F>()==a+b,"Boundary Montgomery addition mismatch");
    }
    std::mt19937_64 random(472917);
    for(size_t i=0;i<10000;++i) {
        std::array<uint64_t,4> aa{random(),random(),random(),random()},bb{random(),random(),random(),random()};
        F a,b; a.import_limbs(std::span<const uint64_t>(aa));b.import_limbs(std::span<const uint64_t>(bb));
        a.reduce();b.reduce();
        auto sa=S::from_field(a),sb=S::from_field(b);
        require(sa.to_field<F>()==a,"Montgomery conversion mismatch");
        require(S::multiply(sa,sb).to_field<F>()==a*b,"Montgomery multiplication mismatch");
        const auto cios=S::multiply_cios(sa,sb);
        raw_field(cios);
        require(cios.to_field<F>()==a*b,"CIOS canonical multiplication mismatch");
        require(raw_field(S::multiply_cios(raw_scalar(a),raw_scalar(b)))==a*b*inverse_radix,"CIOS raw Montgomery mismatch");
        require(S::add(sa,sb).to_field<F>()==a+b,"Montgomery addition mismatch");
    }
    const std::array<F,8> dot_boundaries{F{0u},F{1u},-F{1u},-F{2u},F{"4294967295"},
        F{"18446744073709551615"},F{"340282366920938463463374607431768211455"},
        F{"6277101735386680763835789423207666416102355444464034512895"}};
    for(const auto& left:dot_boundaries)for(const auto& right:dot_boundaries) {
        std::array<F,5> a,b;a.fill(left);b.fill(right);
        check_fused_dot_lengths(a,b,inverse_radix);
    }
    for(size_t trial=0;trial<1000;++trial) {
        std::array<F,5> a,b;
        for(size_t i=0;i<5;++i){a[i]=random_field(random);b[i]=random_field(random);}
        check_fused_dot_lengths(a,b,inverse_radix);
    }
    for(size_t trial=0;trial<114;++trial) {
        std::array<F,5> actual;
        for(size_t lane=0;lane<actual.size();++lane) {
            if(trial<6) actual[lane]=boundaries[trial];
            else if(trial<12) actual[lane]=boundaries[(trial-6+lane)%boundaries.size()];
            else if(trial<14) actual[lane]=boundaries[((trial+lane)%2)*2];
            else actual[lane]=random_field(random);
        }
        auto expected=actual;H::permute(actual);Dense::permute(expected);
        require(actual==expected,"Sparse/dense full-state permutation mismatch");
    }
    const std::array<const char*,8> expected{
        "3189645452812951134069552416917193831410511274589113047219771909643335134806",
        "21169037413304632398966959491321621298235277855892150056496254524308960751902",
        "581067247392861152672980179895940721482083395162192182675803644207201428400",
        "15470150950222797689349890821288386250514600014963524354695550747016517821447",
        "5212417509962418109291736311432358407379997406827676175152691381596136278229",
        "11539400990123442684835801226803412552228799727111654702113060233602829193615",
        "17499887527414235750801796978907933423738540674647928887905438697496432346265",
        "10201698380742741950509639979548510702322808269609505949403416579829437799879"};
    const std::array<size_t,8> lengths{0,1,2,3,4,5,8,9};
    std::vector<F> fields(1324);for(size_t i=0;i<fields.size();++i) fields[i]=uint64_t(i+1);
    for(size_t i=0;i<lengths.size();++i) {
        require(H::hash(D::column,std::span<const F>(fields).first(lengths[i]))==F(expected[i]),"Go/native sponge vector mismatch");
        require(Dense::hash(D::column,std::span<const F>(fields).first(lengths[i]))==F(expected[i]),"Go/dense sponge vector mismatch");
    }
    H::sponge limb_hash(D::column);
    for(size_t i=0;i<9;++i) { const auto limbs=fields[i].export_limbs();limb_hash.absorb_limbs(limbs); }
    require(limb_hash.finish()==F(expected.back()),"Limb sponge vector mismatch");
    std::array<uint32_t,8> noncanonical{};
    mpz_export(noncanonical.data(),nullptr,-1,sizeof(uint32_t),-1,0,F::modulus().get_mpz_t());
    bool rejected=false;
    try {H::sponge invalid(D::column);invalid.absorb_limbs(noncanonical);} catch(const std::invalid_argument&) {rejected=true;}
    require(rejected,"Noncanonical field encoding accepted");
    require(H::compress(fields[0],fields[1])==F("9261495646986707980354368589123317880052041906801246245048089508975593163568"),"Go/native node vector mismatch");
    require(Dense::compress(fields[0],fields[1])==H::compress(fields[0],fields[1]),"Dense/sparse node golden mismatch");
    for(const auto& left:boundaries) for(const auto& right:boundaries)
        require(H::compress(left,right)==Dense::compress(left,right),"Boundary dense/sparse compression mismatch");
    const std::array<size_t,8> byte_lengths{0,1,30,31,32,62,63,125};
    const std::array<const char*,8> bytes_expected{
        "748782128966244011896508079477928343673459621815878434835826815653061073420",
        "21299691834958830943695603158349657079274534854589855891378454713070133278568",
        "1595419787598596321801254643168312987491012862586805456991172234714396152714",
        "6017285126532832247343776643114675731059004275833597135296961265423128344565",
        "4695622526257633792328636558990470655540395889701249804216435542735448191851",
        "16128900160470741136748329502768787781651103395355886871550134228592659426649",
        "19176416927168738138309754308342333884636243130305002731807767816512999609695",
        "3364904153898403306474190085601189284293275612346599041119255452477632023002"};
    std::vector<uint8_t> bytes(125);for(size_t i=0;i<bytes.size();++i) bytes[i]=uint8_t(i);
    for(size_t i=0;i<byte_lengths.size();++i) {
        require(H::hash_bytes(D::program,std::span<const uint8_t>(bytes).first(byte_lengths[i]))==F(bytes_expected[i]),"Go/native byte vector mismatch");
        require(Dense::hash_bytes(D::program,std::span<const uint8_t>(bytes).first(byte_lengths[i]))==F(bytes_expected[i]),"Go/dense byte vector mismatch");
    }
    std::vector<F> random_fields(1324);for(auto& value:random_fields)value=random_field(random);
    const std::array<size_t,24> edge_lengths{0,1,2,3,4,5,6,7,8,9,10,15,16,17,63,64,65,915,916,917,1023,1024,1025,1324};
    for(const auto domain:{static_cast<uint64_t>(D::column),static_cast<uint64_t>(D::tests),~uint64_t{0}}) {
        for(const auto length:edge_lengths) {
            const auto values=std::span<const F>(random_fields).first(length);
            const auto reference=Dense::hash(domain,values);
            require(H::hash(domain,values)==reference,"Sparse/dense random sponge mismatch");
            H::sponge mixed(domain);Dense::sponge dense_limbs(domain);
            for(size_t i=0;i<length;++i) {
                const auto words=values[i].export_limbs();dense_limbs.absorb_limbs(words);
                if(i%2) mixed.absorb(values[i]);else mixed.absorb_limbs(words);
            }
            require(mixed.finish()==reference,"Sparse mixed limb/field sponge mismatch");
            require(dense_limbs.finish()==reference,"Dense limb sponge mismatch");
        }
    }
    std::vector<uint8_t> random_bytes(1025);for(auto& value:random_bytes)value=uint8_t(random());
    for(const size_t length:{size_t{0},size_t{1},size_t{30},size_t{31},size_t{32},size_t{61},size_t{62},
                           size_t{63},size_t{92},size_t{93},size_t{94},size_t{123},size_t{124},size_t{125},
                           size_t{1023},size_t{1024},size_t{1025}}) {
        const auto input=std::span<const uint8_t>(random_bytes).first(length);
        require(H::hash_bytes(D::statement,input)==Dense::hash_bytes(D::statement,input),"Sparse/dense random byte hash mismatch");
    }
    check_sponge_contract<H>();check_sponge_contract<Dense>();
    if(argc>1) {
        const auto started=std::chrono::steady_clock::now();
        F last;
        for(size_t i=0;i<100;++i) last=H::hash(D::column,fields);
        std::cout<<"100 columns x1324 fields seconds "<<std::chrono::duration<double>(std::chrono::steady_clock::now()-started).count()<<" last "<<last.data()<<'\n';
    }
    std::cout<<"Poseidon1 sparse/dense states, native/Go vectors, sponge contracts, CIOS and 5320 fused-dot checks passed\n";
}
