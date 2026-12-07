#include <ligetron/core/hybrid/detail/masked_columns.hpp>
#include <ligetron/core/hybrid/detail/column_encoding.hpp>
#include <ligetron/core/hybrid/detail/fused_tests.hpp>
#include <ligetron/core/hybrid/detail/gpu_poseidon.hpp>
#include <ligetron/core/hybrid/serialization.hpp>
#include <ligetron/core/hybrid/streaming_serialization.hpp>
#include <iostream>

namespace h=ligero::core::hybrid;
using F=ligero::ff::bn254fr;
using Encoder=ligero::ntt::reed_solomon<F>;
using Buffer=ligero::webgpu::buffer_view;
void check(bool condition,const char* error) { if(!condition) throw std::runtime_error(error); }
template<class Fn> void rejects(Fn action) {
    try { action(); } catch(const std::exception&) { return; }
    throw std::runtime_error("Malformed masking relation/proof accepted");
}
std::vector<uint32_t> words(const std::vector<F>& values) {
    std::vector<uint32_t> out(values.size()*8);
    for(size_t i=0;i<values.size();++i) values[i].export_limbs(out.begin()+8*i,8);
    return out;
}

int main(int argc,char** argv) {
    try {
        namespace bn=ligero::ff::bn254;
        const std::filesystem::path shaders=argc==2 ? argv[1] : std::string(PROJECT_ROOT_DIR)+"shader";
        constexpr uint32_t k=512,n=4*k,q=8,ell=k-q;
        h::relation rel;
        rel.columns_protocol=true; rel.masked_columns=true; rel.coset_shift="5"; rel.hash="poseidon1";
        rel.packing_size=k; rel.codeword_size=n; rel.sample_size=q; rel.security_level=128;
        rel.public_input_count=1; rel.relation_rows=2; rel.layout={1,3}; rel.columns=1+4*ell;
        rel.statement="{}"; rel.id=std::string(64,'a'); rel.matrix_digest=std::string(64,'b'); rel.vk_digest=std::string(64,'c');
        h::validation::relation_shape(rel);
        auto relation_json=h::relation_to_json(rel);
        check(h::relation_to_json(h::relation_from_json(relation_json))==relation_json,"Masked relation roundtrip");
        auto bad_relation=relation_json; bad_relation["coset_shift"]="1";
        rejects([&] { h::relation_from_json(bad_relation); });
        bad_relation=relation_json; bad_relation.erase("masking");
        rejects([&] { h::relation_from_json(bad_relation); });
        Encoder encoder(bn::message_root,9,bn::codeword_root,11); encoder.set_coset(F{5u});
        auto masks=h::detail::column_masks<F>::generate(rel,encoder);
        for(size_t row=0;row<3;++row) {
            check(encoder.is_codeword(masks[row],row ? 2*k : k),"Mask degree bound");
            auto decoded=masks[row]; encoder.inplace_decode(decoded);
            if(row==1) {
                F sum; for(size_t i=0;i<ell;++i) sum+=decoded[i];
                check(sum==F{},"Linear mask sum must vanish");
                check(decoded[0]!=F{},"Linear mask must not vanish pointwise");
            }
            if(row==2) for(size_t i=0;i<ell;++i) check(decoded[i]==F{},"Quadratic mask logical zeros");
            if(row==0) check(decoded[k-1]!=F{},"Code mask padding must be random");
        }
        // Every point used in an opening must be outside the complete message
        // subgroup, including its padding positions.
        const F wk=bn::message_root.pow_2exp(19),w2k=bn::message_root.pow_2exp(18),wn=bn::codeword_root.pow_2exp(17);
        F point{5u};
        for(size_t i=0;i<n;++i) { F order; F::powm_ui(order,point,k); check(order!=F{1u},"Coset intersects H_k"); point*=wn; }
        // At q distinct coset samples, the q random padding coordinates span
        // the complete opened column. Check this independently using the
        // Lagrange formula on H_k, including former systematic sample indices.
        const std::vector<uint32_t> sample_indices{0,1,4,13,64,811,1024,2047};
        std::array<std::array<F,q>,q> padding_map;
        F padding_point; F::powm_ui(padding_point,wk,ell);
        for(size_t column=0;column<q;++column) {
            F derivative; F::powm_ui(derivative,padding_point,k-1); derivative*=F{k};
            for(size_t row=0;row<q;++row) {
                F x; F::powm_ui(x,wn,sample_indices[row]); x*=F{5u};
                F numerator; F::powm_ui(numerator,x,k); numerator=numerator-F{1u};
                padding_map[row][column]=numerator/(derivative*(x-padding_point));
            }
            padding_point*=wk;
        }
        for(size_t column=0;column<q;++column) {
            size_t pivot=column; while(pivot<q && padding_map[pivot][column]==F{}) ++pivot;
            check(pivot<q,"Random padding does not hide all opened coordinates");
            std::swap(padding_map[pivot],padding_map[column]);
            for(size_t row=column+1;row<q;++row) {
                const F factor=padding_map[row][column]/padding_map[column][column];
                for(size_t j=column;j<q;++j) padding_map[row][j]=padding_map[row][j]-factor*padding_map[column][j];
            }
        }

        ligero::webgpu_context gpu; gpu.webgpu_init(k,shaders);
        gpu.ntt_init(ell,k,n,F::modulus(),wk.data(),w2k.data(),wn.data());
        rejects([&] { gpu.ntt_set_coset(mpz_class{1},F::modulus()); });
        gpu.ntt_set_coset(mpz_class{5},F::modulus());
        auto decoded_mask=masks[1]; const auto mask_words=words(decoded_mask);
        auto mask_buffer=gpu.make_codeword_buffer(); gpu.write_buffer(mask_buffer,mask_words.data(),mask_words.size());
        gpu.decode_ntt_device(gpu.bind_ntt(mask_buffer)); encoder.inplace_decode(decoded_mask);
        const auto gpu_decoded=gpu.copy_to_host<uint32_t>(mask_buffer),cpu_decoded=words(decoded_mask);
        check(std::equal(gpu_decoded.begin(),gpu_decoded.begin()+k*8,cpu_decoded.begin()),"GPU coset product decode differs from CPU");
        h::detail::encoded_rows values(gpu,rel.layout),coefficients(gpu,rel.layout);
        std::array<std::vector<F>,4> w,c;
        std::array<Buffer,4> wb,cb;
        const uint32_t constants[]={2,3,4,12};
        for(size_t row=0;row<4;++row) {
            w[row].resize(n); c[row].resize(n);
            for(size_t i=0;i<k;++i) w[row][i]=F{i<ell ? constants[row] : uint32_t(123+13*i+row)};
            for(size_t i=0;i<ell;++i) c[row][i]=F{row ? 0u : 1u};
            wb[row]=gpu.make_codeword_buffer(); cb[row]=gpu.make_codeword_buffer();
            const auto ww=words(w[row]),cw=words(c[row]);
            gpu.write_buffer(wb[row],ww.data(),ww.size()); gpu.write_buffer(cb[row],cw.data(),cw.size());
            gpu.encode_ntt_device(gpu.bind_ntt(wb[row])); gpu.encode_ntt_device(gpu.bind_ntt(cb[row]));
            encoder.inplace_encode(w[row]); encoder.inplace_encode(c[row]);
            const auto encoded_words=gpu.copy_to_host<uint32_t>(wb[row]);
            if(encoded_words!=words(w[row])) {
                const auto actual=h::validation::fields<F>(encoded_words,n);
                for(size_t j=0;j<3;++j) std::cerr<<"row "<<row<<" lane "<<j<<" actual "<<actual[j].data()<<" expected "<<w[row][j].data()<<'\n';
                throw std::runtime_error("GPU coset encoding differs from CPU");
            }
            check(gpu.copy_to_host<uint32_t>(cb[row])==words(c[row]),"GPU coefficient coset differs from CPU");
        }
        values.append(std::span<const Buffer>(wb).first(1)); values.append(std::span<const Buffer>(wb).subspan(1));
        coefficients.append(std::span<const Buffer>(cb).first(1)); coefficients.append(std::span<const Buffer>(cb).subspan(1));
        // Batched coset encoding on a nonzero offset must match individual
        // transforms and must leave both guard rows unchanged.
        const size_t row_words=n*8,row_bytes=row_words*4;
        std::vector<uint32_t> batch_words(5*row_words,0xdecafbad);
        for(size_t row=0;row<3;++row) {
            std::vector<F> message(n); for(size_t i=0;i<k;++i) message[i]=F{uint32_t(7+row+i)};
            const auto plain=words(message); std::copy(plain.begin(),plain.end(),batch_words.begin()+(row+1)*row_words);
        }
        auto batch=gpu.make_device_buffer(batch_words.size()*4); gpu.write_buffer(batch,batch_words.data(),batch_words.size());
        gpu.encode_ntt_batch_device(gpu.bind_ntt(batch.slice_bytes(row_bytes,3*row_bytes)),3);
        auto batch_out=gpu.copy_to_host<uint32_t>(batch);
        check(std::equal(batch_out.begin(),batch_out.begin()+row_words,batch_words.begin()),"Leading guard modified");
        check(std::equal(batch_out.end()-row_words,batch_out.end(),batch_words.end()-row_words),"Trailing guard modified");
        for(size_t row=0;row<3;++row) {
            std::vector<uint32_t> slice(batch_words.begin()+(row+1)*row_words,batch_words.begin()+(row+2)*row_words);
            auto message=h::validation::fields<F>(slice,n);
            encoder.inplace_encode(message); const auto expected=words(message);
            check(std::equal(expected.begin(),expected.end(),batch_out.begin()+(row+1)*row_words),"Batched GPU coset encoding differs");
        }
        // The fused inverse-2k/forward-n path extends f(5X), so must not apply
        // the coset scaling for a second time.
        h::challenges<F> challenge{F{13u},F{17u},F{19u},F{},F{23u}};
        h::proof p; p.columns_protocol=true; p.masked_columns=true; p.relation_id=rel.id;
        p.groth16={1}; // Row verification fixture; no pairing claim is made here.
        p.public_inputs.push_back(F{}.export_limbs()); p.instance_sum=(-F{2*ell}).export_limbs();
        h::detail::derive_fused_cached_rows(gpu,challenge,rel.layout,values.rows(),coefficients.rows(),p,shaders,32,true);
        std::vector<F> code(n),linear(n),quad(n); F alpha=challenge.code1;
        for(size_t row=0;row<4;++row) {
            for(size_t i=0;i<n;++i) { code[i]+=alpha*w[row][i]; linear[i]+=w[row][i]*c[row][i]; }
            alpha*=challenge.code1;
        }
        for(size_t i=0;i<n;++i) quad[i]=challenge.quadratic*(w[1][i]*w[2][i]-w[3][i]);
        check(p.code1==words(code) && p.linear==words(linear) && p.quadratic==words(quad),"Fused coset tests differ from direct products");
        h::detail::column_masks<F> committed_masks(gpu,rel,encoder);
        const auto rows=committed_masks.committed_rows(values.rows());
        h::detail::gpu_poseidon::program gpu_hash(gpu,shaders,16,h::detail::gpu_poseidon::kernel_variant::sparse,2048);
        auto gpu_tree=gpu_hash.commit(rows,n);
        h::poseidon_tree tree; tree.assign(h::detail::poseidon_column_leaves(gpu,rows));
        check(tree.root()==gpu_tree.root(),"Mask-inclusive GPU hash differs from CPU hash");
        p.stage1_root=tree.root();
        committed_masks.add_responses(p);
        p.indices=sample_indices;
        h::detail::sample_columns(gpu,values,p.indices,true,p.sampled_stage1_rows);
        h::detail::sample_columns(gpu,coefficients,p.indices,false,p.sampled_stage2_rows);
        committed_masks.open(p.indices,p); p.stage1_decommit=tree.decommit(p.indices);
        p.v=h::columns_fingerprint(rel,p,challenge.s,challenge.r).export_limbs();
        check(h::verify_column_rows(encoder,rel,challenge,p.indices,p),"Honest masked proof rejected");
        const auto encoded=h::proof_to_json(p);
        std::ostringstream stream; h::write_proof_json_streaming(stream,p);
        check(stream.str()==encoded.dump(),"Streaming v4 JSON differs from canonical DOM JSON");
        auto round=h::proof_from_json(encoded,rel);
        check(h::verify_column_rows(encoder,rel,challenge,p.indices,round),"Masked proof roundtrip rejected");
        auto bad=p; bad.mask_rows[0][0]^=1;
        check(!h::verify_column_rows(encoder,rel,challenge,p.indices,bad),"Altered mask accepted");
        bad=p; bad.masked_columns=false;
        check(!h::verify_column_rows(encoder,rel,challenge,p.indices,bad),"Mask downgrade accepted");
        bad=p; bad.quadratic[8]^=1;
        check(!h::verify_column_rows(encoder,rel,challenge,p.indices,bad),"Altered response accepted");
        auto bad_json=encoded; bad_json["stage1"]["mask_rows"].erase(0);
        rejects([&] { h::proof_from_json(bad_json,rel); });
        bad_json=encoded; bad_json["schema"]="ligetron.hybrid.columns.proof.v3";
        rejects([&] { h::proof_from_json(bad_json,rel); });
        Encoder legacy(bn::message_root,9,bn::codeword_root,11);
        check(!h::verify_column_rows(legacy,rel,challenge,p.indices,p),"Legacy encoder accepted v4");
        std::cout<<"Masked columns CPU/GPU, mask constraints, fused tests, commitment and verifier tests passed\n";
        return 0;
    } catch(const std::exception& error) { std::cerr<<error.what()<<'\n'; return 1; }
}
