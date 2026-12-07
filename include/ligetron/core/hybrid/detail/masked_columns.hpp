#pragma once

#include <openssl/rand.h>
#include <ligetron/drbg/aes_ctr.hpp>
#include <ligetron/core/hybrid/columns.hpp>
#include <wgpu.hpp>

namespace ligero::core::hybrid::detail {

// Fresh, independent aggregate masks for coset3-v1. In particular, U has
// random padding as well as random logical values, and L has only a sum-zero
// restriction (not a zero at every logical point). Stronger restrictions would
// disclose information in the published full test-response polynomials.
template <ff::FiniteField Field>
class column_masks {
public:
    using encoded_type = std::array<std::vector<Field>,3>;

    static encoded_type generate(const relation& rel, const ntt::reed_solomon<Field>& encoder) {
        if (!rel.masked_columns || rel.coset_shift!="5" ||
            encoder.coset_shift()!=Field{5u} || encoder.message_size()!=rel.packing_size ||
            encoder.codeword_size()!=rel.codeword_size)
            throw std::invalid_argument("Mask encoder differs from masked relation");
        const size_t k=rel.packing_size, n=rel.codeword_size, ell=k-rel.sample_size;
        if (!ell || ell>=k || n!=4*k) throw std::invalid_argument("Invalid mask dimensions");
        std::array<unsigned char,32> seed;
        if (RAND_bytes(seed.data(),seed.size())!=1) throw std::runtime_error("Cannot seed aggregate masks");
        drbg::aes_ctr_backend random(seed);
        OPENSSL_cleanse(seed.data(),seed.size());
        auto uniform=[&]() {
            mpz_class value;
            for (;;) {
                const auto words=random.template next<uint32_t,8>();
                mpz_import(value.get_mpz_t(),words.size(),-1,sizeof(uint32_t),0,0,words.data());
                if (value<Field::modulus()) return Field(value);
            }
        };
        encoded_type result;
        for (auto& row:result) row.resize(n);
        for (size_t i=0;i<k;++i) result[0][i]=uniform();
        encoder.inplace_encode(result[0]);

        // The even points of H_(2k) are H_k in the same message ordering.
        for (size_t row=1;row<3;++row)
            for (size_t i=0;i<2*k;++i) result[row][i]=uniform();
        Field sum;
        for (size_t i=0;i+1<ell;++i) sum+=result[1][2*i];
        result[1][2*(ell-1)]=Field{}-sum;
        for (size_t i=0;i<ell;++i) result[2][2*i].set_zero();
        ntt::radix2_context<Field> twice(ff::bn254::message_root,std::countr_zero(k)+1);
        for (size_t row=1;row<3;++row) {
            twice.inverse(std::span<Field>(result[row]).first(2*k));
            encoder.encode_coefficients(result[row]);
        }
        return result;
    }

    column_masks(webgpu_context& gpu,const relation& rel,const ntt::reed_solomon<Field>& encoder)
        : values_(generate(rel,encoder)) {
        for(size_t row=0;row<3;++row) {
            std::vector<uint32_t> words(rel.codeword_size*8);
            for(size_t i=0;i<rel.codeword_size;++i) values_[row][i].export_limbs(words.begin()+8*i,8);
            buffers_[row]=gpu.make_codeword_buffer();
            gpu.write_buffer(buffers_[row],words.data(),words.size());
        }
    }

    std::vector<webgpu::buffer_view> committed_rows(std::span<const webgpu::buffer_view> witness) const {
        std::vector<webgpu::buffer_view> result(witness.begin(),witness.end());
        result.insert(result.end(),buffers_.begin(),buffers_.end());
        return result;
    }

    void add_responses(proof& p) const {
        p.masked_columns=true;
        std::array<std::vector<uint32_t>*,3> responses{&p.code1,&p.linear,&p.quadratic};
        for(size_t row=0;row<3;++row) {
            auto& words=*responses[row];
            if (words.size()!=values_[row].size()*8) throw std::runtime_error("Wrong masked test length");
            for(size_t i=0;i<values_[row].size();++i) {
                auto value=validation::field<Field>(std::span<const uint32_t>(words).subspan(8*i,8));
                value+=values_[row][i]; value.export_limbs(words.begin()+8*i,8);
            }
        }
    }

    void open(const std::vector<uint32_t>& indices,proof& p) const {
        for(size_t row=0;row<3;++row) {
            auto& words=p.mask_rows[row]; words.resize(indices.size()*8);
            for(size_t i=0;i<indices.size();++i) {
                if(indices[i]>=values_[row].size()) throw std::out_of_range("Mask sample index");
                values_[row][indices[i]].export_limbs(words.begin()+8*i,8);
            }
        }
    }

private:
    encoded_type values_;
    std::array<webgpu::buffer_view,3> buffers_;
};

} // namespace ligero::core::hybrid::detail
