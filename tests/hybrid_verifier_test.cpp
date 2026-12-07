#include <ligetron/core/hybrid/serialization.hpp>
#include <ligetron/core/hybrid/columns.hpp>
#include <ligetron/core/hybrid/transcript.hpp>
#include <ligetron/core/hybrid/verifier.hpp>
#include <ligetron/ff/bn254fr.hpp>
#include <ligetron/ntt/root_of_unity.hpp>

#include <functional>
#include <iostream>
#include <numeric>
#include <stdexcept>

namespace hy = ligero::core::hybrid;
using field = ligero::ff::bn254fr;
using encoder_type = ligero::ntt::reed_solomon<field>;

void check(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}

template <typename F>
void rejects(F operation, const char* message) {
    try { operation(); } catch (const std::exception&) { return; }
    throw std::runtime_error(message);
}

std::vector<uint32_t> words(const std::vector<field>& values) {
    std::vector<uint32_t> result;
    for (const auto& value : values) {
        const auto limbs = value.export_limbs();
        result.insert(result.end(), limbs.begin(), limbs.end());
    }
    return result;
}

hy::proof fixture(encoder_type& encoder, const hy::relation& rel,
                  const hy::challenges<field>& challenge,
                  const std::vector<uint32_t>& indices, bool bad_multiplication = false) {
    const size_t n = rel.codeword_size, logical = rel.packing_size - rel.sample_size;
    // One linear row x=2 and one multiplication triple (3,4,12).
    // Only the linear row has nonzero b coefficients (all 1), so b0=-12.
    std::array<std::vector<field>, 4> values, randomness, column_powers;
    const uint32_t constants[] = {2, 3, 4, bad_multiplication ? 13u : 12u};
    field spower = challenge.s;
    for (size_t row = 0; row < 4; ++row) {
        values[row].resize(n);
        randomness[row].resize(n);
        column_powers[row].resize(n);
        for (size_t lane = 0; lane < logical; ++lane) {
            values[row][lane] = field{constants[row]};
            randomness[row][lane] = field{row == 0 ? 1u : 0u};
            column_powers[row][lane] = spower;
            spower *= challenge.s;
        }
        // Deliberately do not impose multiplication constraints on mask lanes.
        for (size_t lane = logical; lane < rel.packing_size; ++lane)
            values[row][lane] = field{uint32_t(row + 2)};
        encoder.inplace_encode(values[row]);
        encoder.inplace_encode(randomness[row]);
        encoder.inplace_encode(column_powers[row]);
    }

    hy::proof p;
    p.relation_id = rel.id;
    p.instance_sum = (-field{uint32_t(2 * logical)}).export_limbs();
    field v;
    v.import_limbs(p.instance_sum);
    spower = challenge.s;
    for (size_t lane = 0; lane < logical; ++lane) {
        v += spower;
        spower *= challenge.s;
    }
    p.v = v.export_limbs();
    p.groth16 = {1, 2, 3}; // Row-verifier fixture; pairing verifier is tested separately.

    std::vector<field> code1(n), code2(n), linear(n), quadratic(n), fingerprint(n);
    field c1 = challenge.code1, c2 = challenge.code2;
    for (size_t row = 0; row < 4; ++row) {
        for (size_t col = 0; col < n; ++col) {
            code1[col] += c1 * values[row][col];
            code2[col] += c2 * randomness[row][col];
            linear[col] += values[row][col] * randomness[row][col];
            fingerprint[col] += randomness[row][col] * column_powers[row][col];
        }
        c1 *= challenge.code1;
        c2 *= challenge.code2;
    }
    for (size_t col = 0; col < n; ++col)
        quadratic[col] = challenge.quadratic * (values[1][col] * values[2][col] - values[3][col]);
    p.code1 = words(code1);
    p.code2 = words(code2);
    p.linear = words(linear);
    p.quadratic = words(quadratic);
    p.fingerprint = words(fingerprint);

    std::vector<hy::digest> leaves1, leaves2;
    for (size_t col = 0; col < n; ++col) {
        ligero::vm::zkp::sha256 h1, h2;
        for (size_t row = 0; row < 4; ++row) {
            h1 << values[row][col].export_limbs();
            h2 << randomness[row][col].export_limbs();
        }
        leaves1.push_back(h1.flush_digest());
        leaves2.push_back(h2.flush_digest());
    }
    ligero::vm::zkp::merkle_tree<ligero::vm::zkp::sha256> tree1, tree2;
    tree1 = leaves1;
    tree2 = leaves2;
    p.stage1_root = tree1.root();
    p.stage2_root = tree2.root();
    p.stage1_decommit = tree1.decommit(indices);
    p.stage2_decommit = tree2.decommit(indices);
    size_t first_row = 0;
    for (uint32_t kind : rel.layout) {
        ligero::core::preprocessing::sampled_row a, b;
        a.tag = hy::validation::row_tag(kind, false);
        b.tag = hy::validation::row_tag(kind, true);
        for (size_t row = first_row; row < first_row + kind; ++row) {
            for (uint32_t col : indices) {
                auto wa = values[row][col].export_limbs();
                auto wb = randomness[row][col].export_limbs();
                a.flattened_limbs.insert(a.flattened_limbs.end(), wa.begin(), wa.end());
                b.flattened_limbs.insert(b.flattened_limbs.end(), wb.begin(), wb.end());
            }
        }
        p.sampled_stage1_rows.push_back(std::move(a));
        p.sampled_stage2_rows.push_back(std::move(b));
        first_row += kind;
    }
    return p;
}

void transcript_tests(const hy::relation& rel, const hy::proof& p) {
    struct result {
        hy::challenges<field> challenges;
        std::vector<uint32_t> samples;
        std::vector<std::byte> final_state;
    };
    auto derive = [](const hy::relation& relation, const hy::proof& proof) {
        auto t = hy::statement_transcript(relation);
        const auto r = hy::bind_stage1<field>(t, proof);
        const auto challenges = hy::bind_stage2<field>(t, proof, r);
        const auto samples = hy::bind_tests_and_sample(t, relation, proof);
        return result{challenges, samples, {t.state().begin(), t.state().end()}};
    };
    const auto expected = derive(rel, p);
    const auto repeated = derive(rel, p);
    check(repeated.final_state == expected.final_state && repeated.samples == expected.samples &&
              repeated.challenges.r == expected.challenges.r &&
              repeated.challenges.s == expected.challenges.s,
          "hybrid transcript is not deterministic");
    check(expected.samples.size() == rel.sample_size &&
              std::ranges::is_sorted(expected.samples) &&
              std::adjacent_find(expected.samples.begin(), expected.samples.end()) == expected.samples.end(),
          "hybrid transcript produced invalid samples");
    const std::array domains{expected.challenges.s, expected.challenges.code1,
                             expected.challenges.code2, expected.challenges.quadratic};
    for (size_t i = 0; i < domains.size(); ++i) {
        check(domains[i] != field{}, "hybrid transcript produced a zero challenge");
        for (size_t j = 0; j < i; ++j)
            check(domains[i] != domains[j], "hybrid challenge domains collided");
    }

    auto changed = p;
    changed.stage1_root.data[0] ^= 1;
    check(derive(rel, changed).challenges.r != expected.challenges.r,
          "relation challenge does not bind Stage 1");
    auto other_relation = rel;
    other_relation.id[0] = other_relation.id[0] == '0' ? '1' : '0';
    check(derive(other_relation, p).challenges.r != expected.challenges.r,
          "relation challenge does not bind setup identity");
    changed = p;
    changed.stage2_root.data[0] ^= 1;
    auto changed_result = derive(rel, changed);
    check(changed_result.challenges.s != expected.challenges.s &&
              changed_result.challenges.r == expected.challenges.r,
          "column challenge does not bind Stage 2 in the correct order");
    changed = p;
    changed.instance_sum[0] ^= 1;
    changed_result = derive(rel, changed);
    check(changed_result.challenges.s != expected.challenges.s &&
              changed_result.challenges.r == expected.challenges.r,
          "column challenge does not bind affine contribution in the correct order");

    // Samples are a small set, so a particular mutation can legitimately yield
    // the same set. Check state binding for every mutation and require the set
    // to change for at least one of several deterministic changes per message.
    auto check_sampling_binding = [&](auto mutate) {
        bool samples_changed = false;
        for (uint32_t bit = 0; bit < 8; ++bit) {
            auto modified = p;
            mutate(modified, uint32_t{1} << bit);
            const auto actual = derive(rel, modified);
            check(actual.final_state != expected.final_state,
                  "column sampling transcript omits a derived message");
            check(actual.challenges.r == expected.challenges.r &&
                      actual.challenges.s == expected.challenges.s,
                  "derived rows changed earlier transcript challenges");
            samples_changed |= actual.samples != expected.samples;
        }
        check(samples_changed, "column samples do not depend on a derived message");
    };
    for (auto member : {&hy::proof::code1, &hy::proof::code2, &hy::proof::linear,
                        &hy::proof::quadratic, &hy::proof::fingerprint}) {
        check_sampling_binding([&](hy::proof& modified, uint32_t mask) {
            (modified.*member)[0] ^= mask;
        });
    }
    check_sampling_binding([](hy::proof& modified, uint32_t mask) { modified.v[0] ^= mask; });

    changed = p;
    changed.groth16 = {9, 8, 7, 6};
    changed_result = derive(rel, changed);
    check(changed_result.final_state == expected.final_state &&
              changed_result.samples == expected.samples,
          "Groth16 prover randomness unexpectedly changes Ligetron sampling");
}

void public_binding_tests() {
    hy::relation rel;
    rel.columns_protocol=true; rel.hash="poseidon1"; rel.public_input_count=2;
    rel.packing_size=8; rel.codeword_size=32; rel.sample_size=2;
    rel.security_level=128; rel.relation_rows=2; rel.columns=7; rel.layout={1};
    rel.statement="{}"; rel.id=std::string(64,'a');
    rel.matrix_digest=std::string(64,'b'); rel.vk_digest=std::string(64,'c');
    const auto encoded=hy::relation_to_json(rel);
    check(encoded.at("schema")=="ligetron.hybrid.columns.relation.v3", "Dynamic relation schema missing");
    check(hy::relation_from_json(encoded).public_input_count==2, "Dynamic relation count lost");
    auto malformed=encoded; malformed["public_input_count"]=0;
    rejects([&]{hy::relation_from_json(malformed);},"Zero-arity v3 relation accepted");
    malformed=encoded; malformed["public_input_count"]=65;
    rejects([&]{hy::relation_from_json(malformed);},"Oversized dynamic input count accepted");

    hy::proof p; p.columns_protocol=true; p.relation_id=rel.id;
    p.public_inputs={field{7u}.export_limbs(),field{11u}.export_limbs()};
    const field r{3u},s{5u};
    const auto correction=hy::columns_public_correction(rel,p,r);
    check(correction==field{120u}, "Public correction power/order mismatch");
    p.instance_sum=(field{17u}-correction).export_limbs();
    p.sampled_stage2_rows={{hy::validation::row_tag(1,true),words({field{2u},field{3u}})}};
    check(hy::columns_fingerprint(rel,p,s,r)==field{102u}, "Fixed-matrix fingerprint correction failed");
    rejects([&]{hy::columns_fingerprint(rel,p,s);},"Dynamic fingerprint accepted missing r");
    auto first=hy::columns_statement_transcript(rel);
    hy::columns_bind_public_inputs(first,rel,p);
    const auto first_challenge=hy::columns_bind_stage1<field>(first,p).r;
    p.public_inputs[0]=field{13u}.export_limbs();
    auto second=hy::columns_statement_transcript(rel);
    hy::columns_bind_public_inputs(second,rel,p);
    check(hy::columns_bind_stage1<field>(second,p).r!=first_challenge,
          "Relation challenge does not bind dynamic statement");
    check(hy::columns_fingerprint(rel,p,s,r)!=field{102u},"Changed public input accepted old affine term");
    p.instance_sum=(field{17u}-hy::columns_public_correction(rel,p,r)).export_limbs();
    check(hy::columns_fingerprint(rel,p,s,r)==field{102u}, "Fingerprint does not retain fixed A across instances");
    p.public_inputs.pop_back();
    rejects([&]{hy::columns_bind_public_inputs(second,rel,p);},"Missing dynamic public input accepted");
}

int main() {
    try {
        public_binding_tests();
        encoder_type encoder(ligero::ff::bn254::message_root, 3,
                             ligero::ff::bn254::codeword_root, 5);
        hy::relation rel;
        rel.packing_size = 8;
        rel.codeword_size = 32;
        rel.sample_size = 2;
        rel.security_level = 128;
        rel.relation_rows = 1;
        rel.columns = 25;
        rel.layout = {1, 3};
        rel.statement = "{}";
        rel.id = std::string(64, 'a');
        rel.matrix_digest = std::string(64, 'b');
        rel.vk_digest = std::string(64, 'c');
        const hy::challenges<field> challenge{field{3u}, field{5u}, field{7u}, field{11u}, field{13u}};
        const std::vector<uint32_t> samples{3, 17};
        auto p = fixture(encoder, rel, challenge, samples);
        auto verify = [&](const hy::proof& value) {
            return hy::verify_rows(encoder, rel, challenge, samples, value);
        };
        check(verify(p), "valid hybrid rows rejected");
        check(!verify(fixture(encoder, rel, challenge, samples, true)),
              "invalid witness multiplication accepted");
        auto parsed_rel = hy::relation_from_json(hy::relation_to_json(rel));
        auto parsed = hy::proof_from_json(hy::proof_to_json(p), parsed_rel);
        check(verify(parsed), "hybrid JSON roundtrip failed");
        transcript_tests(rel, p);

        auto bad = p;
        bad.relation_id[0] = '0';
        check(!verify(bad), "wrong relation accepted");
        bad = p;
        bad.v[0] ^= 1;
        check(!verify(bad), "wrong shared v accepted");
        bad = p;
        bad.instance_sum[0] ^= 1;
        check(!verify(bad), "wrong affine contribution accepted");
        bad = p;
        bad.sampled_stage1_rows[1].tag = ligero::core::preprocessing::sampled_row_tag::stage1_linear_witness;
        check(!verify(bad), "quadratic-to-linear relabeling accepted");
        bad = p;
        bad.sampled_stage1_rows[0].flattened_limbs[0] ^= 1;
        check(!verify(bad), "modified witness opening accepted");
        bad = p;
        bad.stage2_root.data[0] ^= 1;
        check(!verify(bad), "wrong Stage-2 commitment accepted");
        // Coordinate zero is not sampled. A sampled-column-only verifier would
        // miss this corruption; degree validation must reject it.
        for (auto member : {&hy::proof::linear, &hy::proof::quadratic, &hy::proof::fingerprint,
                            &hy::proof::code1, &hy::proof::code2}) {
            bad = p;
            (bad.*member)[0] ^= 1;
            check(!verify(bad), "unsampled high-degree corruption accepted");
        }
        bad = p;
        bad.code2[7] |= 0x80000000u;
        check(!verify(bad), "noncanonical field accepted");
        auto changed_challenge = challenge;
        changed_challenge.s = field{6u};
        check(!hy::verify_rows(encoder, rel, changed_challenge, samples, p),
              "unrelated fingerprint challenge accepted");

        auto encoded = hy::proof_to_json(p);
        encoded["stage0"] = nlohmann::json::object();
        rejects([&] { hy::proof_from_json(encoded, rel); }, "legacy stage accepted");
        encoded = hy::proof_to_json(p);
        encoded["linear"][0] = -1;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "negative limb accepted");
        encoded = hy::proof_to_json(p);
        encoded["linear"][0] = uint64_t{1} << 32;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "overflowing limb accepted");
        encoded = hy::proof_to_json(p);
        encoded["linear"][0] = 1.0;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "floating-point limb accepted");
        encoded = hy::proof_to_json(p);
        encoded["stage2"]["opening"]["indices"][0] = 4;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "different sample sets accepted");
        encoded = hy::proof_to_json(p);
        encoded["stage1"]["opening"]["nodes"][0][0] = 0;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "wrong sibling position accepted");
        encoded = hy::proof_to_json(p);
        encoded["stage1"]["rows"][1]["tag"] = 2;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "wrong row layout accepted");
        encoded = hy::proof_to_json(p);
        encoded["code1"][7] = 0x80000000u;
        rejects([&] { hy::proof_from_json(encoded, rel); }, "noncanonical JSON field accepted");
        std::cout << "hybrid verifier, serialization, and transcript tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
