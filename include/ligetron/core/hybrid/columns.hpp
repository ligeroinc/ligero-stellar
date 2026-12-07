#pragma once
#include <optional>

#include <ligetron/core/hybrid/transcript.hpp>
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/core/hybrid/poseidon_protocol.hpp>

namespace ligero::core::hybrid {

struct columns_transcript { std::optional<transcript> sha; poseidon_field state; bool poseidon = false; };

inline columns_transcript columns_statement_transcript(const relation& rel) {
    columns_transcript result{std::nullopt,{},rel.hash == "poseidon1"};
    if (result.poseidon) result.state = poseidon1<poseidon_field>::hash_bytes(poseidon1_domain::relation,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(rel.id.data()),rel.id.size()));
    else {
        result.sha.emplace(domain{"ligetron.hybrid.columns.v2"});
        *result.sha << domain{"trusted relation"} << rel.id;
    }
    return result;
}

// Public bindings occupy the first m linear equations. Their fixed matrix rows
// contain +w_i; the changing -x_i contribution is checked online. Including x
// before r prevents choosing the statement to cancel a sampled linear test.
inline void columns_bind_public_inputs(columns_transcript& context, const relation& rel, const proof& p) {
    validation::require(p.public_inputs.size() == rel.public_input_count,
                        "Wrong dynamic public input count");
    if (!rel.public_input_count) return;
    validation::require(context.poseidon && rel.public_input_count <= 64,
                        "Dynamic public inputs require Poseidon1");
    poseidon1<poseidon_field>::sponge hash(poseidon1_domain::public_inputs);
    hash.absorb(context.state); hash.absorb(poseidon_field{rel.public_input_count});
    for (const auto& words : p.public_inputs) hash.absorb(validation::field<poseidon_field>(words));
    context.state = hash.finish();
}

template <typename Field>
Field columns_public_correction(const relation& rel, const proof& p, const Field& r) {
    validation::require(p.public_inputs.size() == rel.public_input_count,
                        "Wrong dynamic public input count");
    validation::require(!rel.public_input_count || r != Field{}, "Missing public binding challenge");
    Field correction{}, power = r;
    for (const auto& words : p.public_inputs) {
        correction += power * validation::field<Field>(words);
        power *= r;
    }
    return correction;
}

template <typename Field>
challenges<Field> columns_bind_stage1(columns_transcript& context, const proof& p) {
    if (context.poseidon) {
        context.state=poseidon_hash(poseidon1_domain::stage1,{context.state,poseidon_digest_field(p.stage1_root)});
        return {poseidon_challenge(poseidon1_domain::r,context.state), Field{1u},
            poseidon_challenge(poseidon1_domain::code,context.state),Field{},
            poseidon_challenge(poseidon1_domain::quadratic,context.state)};
    }
    auto& t=*context.sha;
    t << domain{"stage 1 commitment"} << p.stage1_root;
    return {challenge<Field>(t, "relation challenge r"), Field{1u},
        challenge<Field>(t, "stage 1 code challenge"), Field{0u},
        challenge<Field>(t, "witness quadratic challenge")};
}

inline std::vector<uint32_t> columns_bind_tests(columns_transcript& context, const relation& rel, const proof& p) {
    if (context.poseidon) {
        poseidon1<poseidon_field>::sponge hash(poseidon1_domain::tests); hash.absorb(context.state);
        for (const auto* row : {&p.code1,&p.linear,&p.quadratic}) {
            hash.absorb(poseidon_field{rel.codeword_size});
            for (size_t offset=0;offset<row->size();offset+=8) hash.absorb_limbs(std::span(*row).subspan(offset,8));
        }
        context.state=hash.finish(); return poseidon_sample(context.state,rel.codeword_size,rel.sample_size);
    }
    auto& t=*context.sha;
    t << domain{"derived rows"};
    append_words(t, p.code1); append_words(t, p.linear); append_words(t, p.quadratic);
    t << domain{"column sampling"};
    if (!rel.sample_size || rel.sample_size >= rel.codeword_size)
        throw std::invalid_argument("Invalid column sampling parameters");
    std::vector<uint32_t> candidates(rel.codeword_size), indices;
    std::iota(candidates.begin(), candidates.end(), 0u);
    vm::mpz_random_engine random(t.state());
    vm::portable_sample(candidates.begin(), candidates.end(), std::back_inserter(indices), rel.sample_size, random);
    std::ranges::sort(indices);
    return indices;
}

template <typename Field>
Field columns_bind_openings(columns_transcript& context, const proof& p) {
    if (context.poseidon) {
        poseidon1<poseidon_field>::sponge hash(poseidon1_domain::coefficients); hash.absorb(context.state);
        hash.absorb_limbs(p.instance_sum);
        uint64_t count=0; for (const auto& row : p.sampled_stage2_rows) count+=row.flattened_limbs.size()/8;
        hash.absorb(poseidon_field{static_cast<unsigned long>(count)});
        for (const auto& row : p.sampled_stage2_rows)
            for (size_t offset=0;offset<row.flattened_limbs.size();offset+=8)
                hash.absorb_limbs(std::span(row.flattened_limbs).subspan(offset,8));
        context.state=hash.finish(); return poseidon_challenge(poseidon1_domain::s,context.state);
    }
    auto& t=*context.sha;
    // The coefficient columns and affine term must be bound BEFORE s. Their
    // values cannot be adapted to the fingerprint challenge.
    t << domain{"coefficient columns and affine term"};
    append_words(t, p.instance_sum);
    for (const auto& row : p.sampled_stage2_rows) append_words(t, row.flattened_limbs);
    return challenge<Field>(t, "late column fingerprint challenge s");
}

template <ff::FiniteField Field>
Field columns_fingerprint(const relation& rel, const proof& p, const Field& s, const Field& r = Field{}) {
    Field result = validation::field<Field>(p.instance_sum) + columns_public_correction(rel,p,r), power = s;
    validation::require(p.sampled_stage2_rows.size() == rel.layout.size(), "Wrong coefficient row schedule");
    for (size_t event = 0; event < rel.layout.size(); ++event) {
        const auto& row = p.sampled_stage2_rows[event];
        validation::require(row.tag == validation::row_tag(rel.layout[event], true), "Wrong coefficient row tag");
        for (const auto& value : validation::fields<Field>(row.flattened_limbs, rel.layout[event] * rel.sample_size)) {
            result += power * value;
            power *= s;
        }
    }
    return result;
}

// Verify the Ligetron equations. The caller must verify the companion using
// exactly (r,s,F,indices); there is no commitment or code test for coefficients.
template <ff::FiniteField Field>
bool verify_column_rows(ntt::reed_solomon<Field>& encoder, const relation& rel,
                        const challenges<Field>& challenge, const std::vector<uint32_t>& indices,
                        const proof& p) {
    try {
        using validation::require;
        validation::relation_shape(rel); validation::sampling(indices, rel);
        require(rel.columns_protocol && p.columns_protocol && p.relation_id == rel.id,
                "Wrong column protocol relation");
        require(p.masked_columns==rel.masked_columns,"Wrong column masking protocol");
        require(encoder.coset_shift()==Field{rel.masked_columns ? 5u : 1u},"Wrong column encoding coset");
        require(p.indices == indices, "Column proof samples differ from transcript");
        require(encoder.message_size() == rel.packing_size && encoder.codeword_size() == rel.codeword_size,
                "Column encoder differs from setup");
        validation::opening(p.stage1_decommit, rel, indices);
        require(p.sampled_stage1_rows.size() == rel.layout.size() && p.sampled_stage2_rows.size() == rel.layout.size(),
                "Wrong column proof row count");
        const auto n = rel.codeword_size, samples = rel.sample_size;
        const auto logical = rel.packing_size - samples;
        auto code = validation::fields<Field>(p.code1, n);
        auto linear = validation::fields<Field>(p.linear, n);
        auto quadratic = validation::fields<Field>(p.quadratic, n);
        require(encoder.is_codeword(code), "Column witness code-test degree failed");
        const auto product_bound=2*rel.packing_size-(rel.masked_columns ? 0u : 1u);
        require(encoder.is_codeword(linear, product_bound) &&
                encoder.is_codeword(quadratic, product_bound), "Column product-test degree failed");
        ff::power_sequence<Field> codes(challenge.code1, 1u), quadratics(challenge.quadratic, 1u);
        std::vector<Field> ca(samples), la(samples), qa(samples);
        std::vector<vm::zkp::sha256> hashes(samples);
        std::vector<typename poseidon1<Field>::sponge> poseidon_hashes;
        if (rel.hash=="poseidon1") for (size_t i=0;i<samples;++i) poseidon_hashes.emplace_back(poseidon1_domain::column);
        for (size_t event = 0; event < rel.layout.size(); ++event) {
            const auto kind = rel.layout[event];
            const auto& wrow = p.sampled_stage1_rows[event];
            const auto& crow = p.sampled_stage2_rows[event];
            require(wrow.tag == validation::row_tag(kind, false) && crow.tag == validation::row_tag(kind, true),
                    "Column proof row tag mismatch");
            const auto w = validation::fields<Field>(wrow.flattened_limbs, kind * samples);
            const auto c = validation::fields<Field>(crow.flattened_limbs, kind * samples);
            for (uint32_t row = 0; row < kind; ++row) {
                const auto alpha = codes.next();
                for (size_t i = 0; i < samples; ++i) {
                    const auto offset = row * samples + i;
                    ca[i] += alpha * w[offset]; la[i] += w[offset] * c[offset];
                    if (rel.hash=="poseidon1") poseidon_hashes[i].absorb(w[offset]);
                    else hashes[i] << w[offset].export_limbs();
                }
            }
            if (kind == 3) {
                const auto gamma = quadratics.next();
                for (size_t i = 0; i < samples; ++i)
                    qa[i] += gamma * (w[i] * w[samples+i] - w[2*samples+i]);
            }
        }
        if (rel.masked_columns) {
            for(size_t row=0;row<3;++row) {
                const auto values=validation::fields<Field>(p.mask_rows[row],samples);
                auto& aggregate=row==0 ? ca : row==1 ? la : qa;
                for(size_t i=0;i<samples;++i) {
                    aggregate[i]+=values[i]; poseidon_hashes[i].absorb(values[i]);
                }
            }
        } else for(const auto& row:p.mask_rows) require(row.empty(),"Legacy proof has masking rows");
        std::vector<digest> leaves;
        for (size_t i = 0; i < samples; ++i) {
            leaves.push_back(rel.hash=="poseidon1" ? poseidon_digest(poseidon_hashes[i].finish()) : hashes[i].flush_digest());
            require(code[indices[i]] == ca[i] && linear[indices[i]] == la[i] && quadratic[indices[i]] == qa[i],
                    "Column sampled test equality failed");
        }
        using tree = vm::zkp::merkle_tree<vm::zkp::sha256>;
        const auto root=rel.hash=="poseidon1" ? poseidon_tree::recommit(leaves,p.stage1_decommit) : tree::recommit(leaves,p.stage1_decommit);
        require(root == p.stage1_root, "Column Stage-1 commitment failed");
        encoder.inplace_decode(linear); encoder.inplace_decode(quadratic);
        Field sum = validation::field<Field>(p.instance_sum);
        for (size_t i = 0; i < logical; ++i) {
            sum += linear[i]; require(quadratic[i] == Field{}, "Column witness multiplication failed");
        }
        require(sum == Field{}, "Column linear test failed");
        require(columns_fingerprint(rel, p, challenge.s, challenge.r) == validation::field<Field>(p.v), "Column fingerprint mismatch");
        return true;
    } catch (const std::exception& e) {
        LIGERO_LOG_DEBUG << "column row verification failed: " << e.what();
        return false;
    }
}

} // namespace ligero::core::hybrid
