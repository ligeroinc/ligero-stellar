#pragma once

#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

#include <ligetron/core/hybrid/common.hpp>
#include <ligetron/core/hybrid/detail/batched_commitment.hpp>
#include <ligetron/core/hybrid/detail/derived_rows.hpp>
#include <ligetron/core/hybrid/detail/encoded_rows.hpp>
#include <ligetron/core/hybrid/detail/coefficient_matrix.hpp>
#include <ligetron/core/preprocessing/backend_base.hpp>
#include <ligetron/core/preprocessing/detail/commitment.hpp>
#include <ligetron/core/preprocessing/detail/row_buffers.hpp>
#include <ligetron/core/preprocessing/detail/sampler.hpp>
#include <util/log.hpp>

namespace ligero::core::hybrid {

// Occurrence counts and lookup metadata have no role in the hybrid relation.
template <typename Field>
struct monomial {
    uint32_t exp = 0;
    Field coeff{};
    void reset() { exp = 0; coeff.set_zero(); }
};

template <stage Stage>
inline constexpr bool masks_enabled =
    Stage == stage::stage1 || Stage == stage::stage5 || Stage == stage::stage6;

/** CPU extraction plus the four online passes, with no online matrix processing. */
template <ff::FiniteField Field, stage Stage, typename Hasher = vm::zkp::sha256>
class backend : public preprocessing::backend_base<Field, monomial<Field>, monomial<Field>,
                                                   masks_enabled<Stage>> {
public:
    using field_type = Field;
    using digest_type = typename Hasher::digest;
    using base_type = preprocessing::backend_base<Field, monomial<Field>, monomial<Field>,
                                                 masks_enabled<Stage>>;
    using randomness_type = monomial<Field>;
    using randomness_pool_type = typename base_type::randomness_pool_type;
    using randomness_ptr = typename base_type::randomness_ptr;
    using typename base_type::instance_type;
    using typename base_type::linear_witness_matrix_row;
    using typename base_type::quadratic_witness_matrix_rows;
    using typename base_type::value_type;
    using typename base_type::witness_ptr;
    using typename base_type::witness_type;

    backend(uint32_t logical_width, uint32_t padded_width,
            const std::filesystem::path& path, std::vector<uint32_t>& layout,
            extraction_info& info)
        requires(Stage == stage::extract)
        : logical_width_(logical_width), padded_width_(padded_width),
          randomness_pool_(512), output_layout_(&layout), extraction_info_(&info),
          matrix_path_(path), partial_path_(path.string() + ".partial"),
          matrix_(partial_path_, std::ios::out | std::ios::binary | std::ios::trunc) {
        if (!logical_width || logical_width > padded_width ||
            padded_width > std::numeric_limits<uint32_t>::max() / 4u) {
            throw std::invalid_argument("Invalid hybrid extraction dimensions");
        }
        layout.clear();
        info = {};
        matrix_ << "# ligetron-stage0-matrix-v1\n"
                << "# modulus\t" << Field::modulus() << '\n'
                << "# columns\trow_exponent\twitness_column\tcoefficient\n";
        check_matrix();
    }

    template <typename Seed>
    backend(webgpu_context& executor, Seed seed, std::vector<digest_type>& digests,
            const std::vector<uint32_t>& layout, detail::encoded_rows* cache = nullptr,
            detail::coefficient_matrix<Field>* matrix = nullptr,
            size_t encode_batch_rows = 64, bool skip_hash = false, bool uniform_padding = false)
        requires(Stage == stage::stage1)
        : base_type(std::move(seed)), executor_(&executor),
          logical_width_(executor.message_size()), padded_width_(executor.padding_size()),
          randomness_pool_(512), expected_layout_(&layout), cache_(cache), matrix_capture_(matrix) {
        this->uniform_encoding_padding(uniform_padding);
        if (encode_batch_rows) {
            batched_commitment_.emplace(executor, digests, cache, encode_batch_rows, skip_hash);
        } else {
            if (skip_hash) throw std::runtime_error("Skipped hash requires encoded batch cache");
            executor.sha256_init(executor.encoding_size());
            values_.initialize(executor);
            commitment_.initialize(executor, values_.linear(), values_.quadratic(), digests);
        }
    }

    backend(webgpu_context& executor, Field r, std::vector<digest_type>& digests,
            proof& sink, const std::vector<uint32_t>& layout, detail::encoded_rows* cache = nullptr)
        requires(Stage == stage::stage2)
        : executor_(&executor), logical_width_(executor.message_size()),
          padded_width_(executor.padding_size()), randomness_pool_(512),
          expected_layout_(&layout), proof_(&sink), cache_(cache), r_(std::move(r)) {
        executor.powmod_init(32);
        executor.sha256_init(executor.encoding_size());
        coefficients_.initialize(executor, r_);
        commitment_.initialize(executor, coefficients_.linear(), coefficients_.quadratic(), digests);
    }

    template <typename Seed>
    backend(webgpu_context& executor, Seed seed, const challenges<Field>& randomness,
            proof& sink, const std::vector<uint32_t>& layout)
        requires(Stage == stage::stage5)
        : base_type(std::move(seed)), executor_(&executor),
          logical_width_(executor.message_size()), padded_width_(executor.padding_size()),
          randomness_pool_(512), expected_layout_(&layout), proof_(&sink), r_(randomness.r) {
        initialize_witness_rows();
        tests_.emplace(executor, randomness, values_.quadratic(), coefficients_.quadratic());
    }

    template <typename Seed>
    backend(webgpu_context& executor, Seed seed, const challenges<Field>& randomness,
            const std::vector<uint32_t>& indices, proof& sink,
            const std::vector<uint32_t>& layout)
        requires(Stage == stage::stage6)
        : base_type(std::move(seed)), executor_(&executor),
          logical_width_(executor.message_size()), padded_width_(executor.padding_size()),
          randomness_pool_(512), expected_layout_(&layout), proof_(&sink), r_(randomness.r) {
        initialize_witness_rows();
        executor.sampling_init(indices);
        sink.sampled_stage1_rows.clear();
        sink.sampled_stage2_rows.clear();
        using preprocessing::detail::sampler;
        using enum preprocessing::sampled_row_tag;
        linear_sampler_ = sampler::builder(executor, indices.size())
                              .sample(values_.linear()[0])
                              .sync_to(sink.sampled_stage1_rows, stage1_linear_witness)
                              .sample(coefficients_.linear()[0])
                              .sync_to(sink.sampled_stage2_rows, stage2_linear_randomness)
                              .build();
        auto value_rows = values_.quadratic();
        auto coefficient_rows = coefficients_.quadratic();
        quadratic_sampler_ = sampler::builder(executor, indices.size())
                                 .sample(value_rows[0]).sample(value_rows[1]).sample(value_rows[2])
                                 .sync_to(sink.sampled_stage1_rows, stage1_quadratic_witness)
                                 .sample(coefficient_rows[0]).sample(coefficient_rows[1])
                                 .sample(coefficient_rows[2])
                                 .sync_to(sink.sampled_stage2_rows, stage2_quadratic_randomness)
                                 .build();
    }

    size_t message_size() const noexcept override { return logical_width_; }
    size_t padded_message_size() const noexcept override { return padded_width_; }
    size_t codeword_size() const noexcept override { return 4u * padded_width_; }

    // The resident Stage-1 prover consumes witness rows only; affine terms
    // already live in the fixed coefficient matrix. Extraction/capture and
    // later stages still need their original randomness bookkeeping.
    bool needs_affine_randomness() const noexcept { return records_randomness(); }

    randomness_ptr derive_linear_randomness() override {
        auto result = randomness_pool_.acquire_resource();
        if (records_randomness()) {
            if (next_exponent_ == std::numeric_limits<uint32_t>::max()) {
                throw std::overflow_error("Hybrid relation exponent exceeds uint32");
            }
            result->exp = next_exponent_++;
            result->coeff.set_one();
        }
        return result;
    }

    randomness_ptr scale_randomness(const randomness_type& randomness,
                                    const value_type& value) override {
        auto result = randomness_pool_.acquire_resource();
        if (records_randomness()) {
            result->exp = randomness.exp;
            Field::mul(result->coeff, randomness.coeff, value);
        }
        return result;
    }

    void apply_randomness(const instance_type& instance, const randomness_type& randomness,
                          util::sign sign) override {
        if constexpr (Stage == stage::extract || Stage == stage::stage2 || Stage == stage::stage1) {
            if constexpr (Stage == stage::stage1) { if (!matrix_capture_) return; }
            Field coefficient = instance.val() * randomness.coeff;
            if (sign.is_negative()) { coefficient = -coefficient; }
            if constexpr (Stage == stage::extract) {
                write_entry(randomness.exp, 0u, coefficient);
            } else if constexpr (Stage == stage::stage1) {
                matrix_capture_->add_affine(randomness.exp, coefficient);
            } else {
                Field power;
                Field::powm_ui(power, r_, randomness.exp);
                instance_sum_ += coefficient * power;
            }
        }
    }

    void apply_randomness(witness_type& witness, const randomness_type& randomness,
                          util::sign sign) override {
        if (records_randomness()) {
            auto entry = randomness_pool_.acquire_resource();
            entry->exp = randomness.exp;
            entry->coeff = sign.is_positive() ? randomness.coeff : -randomness.coeff;
            witness.rand().push_back(std::move(entry));
        }
    }

    void process_linear_witness_matrix_row(linear_witness_matrix_row& row) override {
        // wire_manager flushes pending rows from its destructor. If the VM or
        // a previous row already failed, do not throw again or write a partial
        // transcript while the original exception is unwinding.
        if (std::uncaught_exceptions()) { return; }
        event(1u);
        if constexpr (Stage == stage::extract) {
            for (size_t i = 0; i < logical_width_; ++i) { extract_witness(*row[i]); }
        } else {
            if constexpr (Stage == stage::stage1) {
                if (matrix_capture_) {
                    for (size_t i = 0; i < logical_width_; ++i)
                        matrix_capture_->append_column(row[i]->rand());
                }
                if (batched_commitment_) {
                    constexpr auto limbs = ff::field_traits<Field>::num_u64_limbs;
                    if (row.size() != padded_width_)
                        throw std::runtime_error("Unexpected Stage-1 padded row width");
                    batched_commitment_->append_event(1, [&](size_t, std::span<uint64_t> out) {
                        for (size_t i = 0; i < row.size(); ++i)
                            row[i]->val().export_limbs(out.begin() + i * limbs, limbs);
                    });
                    return;
                }
            }
            if constexpr (masks_enabled<Stage>) { values_.prepare_linear(row); }
            if constexpr (Stage != stage::stage1) { coefficients_.prepare_linear(row); }
            if constexpr (Stage == stage::stage1 || Stage == stage::stage2) {
                if (cache_) {
                    if constexpr (Stage == stage::stage1) cache_->append(values_.linear());
                    else cache_->append(coefficients_.linear());
                }
                commitment_.commit_linear();
            } else if constexpr (Stage == stage::stage5) {
                tests_->linear();
            } else {
                linear_sampler_.run();
            }
        }
    }

    void process_quadratic_witness_matrix_rows(quadratic_witness_matrix_rows& rows) override {
        if (std::uncaught_exceptions()) { return; }
        event(3u);
        if constexpr (Stage == stage::extract) {
            for (size_t component = 0; component < 3; ++component) {
                for (size_t i = 0; i < logical_width_; ++i) {
                    extract_witness(*rows[i][component]);
                }
            }
        } else {
            if constexpr (Stage == stage::stage1) {
                if (matrix_capture_) {
                    for (size_t component = 0; component < 3; ++component)
                        for (size_t i = 0; i < logical_width_; ++i)
                            matrix_capture_->append_column(rows[i][component]->rand());
                }
                if (batched_commitment_) {
                    constexpr auto limbs = ff::field_traits<Field>::num_u64_limbs;
                    if (rows.size() != padded_width_)
                        throw std::runtime_error("Unexpected Stage-1 padded row width");
                    batched_commitment_->append_event(3,
                        [&](size_t component, std::span<uint64_t> out) {
                            for (size_t i = 0; i < rows.size(); ++i)
                                rows[i][component]->val().export_limbs(
                                    out.begin() + i * limbs, limbs);
                        });
                    return;
                }
            }
            if constexpr (masks_enabled<Stage>) { values_.prepare_quadratic(rows); }
            if constexpr (Stage != stage::stage1) { coefficients_.prepare_quadratic(rows); }
            if constexpr (Stage == stage::stage1 || Stage == stage::stage2) {
                if (cache_) {
                    if constexpr (Stage == stage::stage1) cache_->append(values_.quadratic());
                    else cache_->append(coefficients_.quadratic());
                }
                commitment_.commit_quadratic();
            } else if constexpr (Stage == stage::stage5) {
                tests_->quadratic();
            } else {
                quadratic_sampler_.run();
            }
        }
    }

    // Legacy replay hooks stay unchanged. The opt-in v4 columns driver commits
    // its three independent masks with Stage 1 and adds them to the responses;
    // these masks must not become witness events or coefficient-matrix rows.
    void process_code_mask(std::span<const witness_ptr>) override {}
    void process_linear_mask(std::span<const witness_ptr>) override {}
    void process_quadratic_mask(std::span<const witness_ptr>) override {}

    void shutdown() override {
        if (finished_ || std::uncaught_exceptions()) { return; }
        // Drivers finalize explicitly before destroying wire_manager, whose
        // destructor is noexcept. A completion failure must not be retried by
        // that destructor during unwinding.
        finished_ = true;
        if constexpr (Stage == stage::extract) {
            matrix_ << "# complete\t" << next_exponent_ - 1u << '\t' << next_column_
                    << '\t' << entry_count_ << '\n';
            matrix_.close();
            check_matrix();
            std::filesystem::rename(partial_path_, matrix_path_);
            *extraction_info_ = {next_exponent_ - 1u, next_column_, entry_count_};
        } else {
            if (event_index_ != expected_layout_->size()) {
                throw std::runtime_error("Hybrid witness row schedule ended early");
            }
            if constexpr (Stage == stage::stage1 || Stage == stage::stage2) {
                if (batched_commitment_) {
                    batched_commitment_->finish();
                } else {
                    if (cache_) cache_->require_complete();
                    commitment_.finish();
                }
            }
            if constexpr (Stage == stage::stage1) {
                if (matrix_capture_) {
                    if (next_exponent_ - 1u != matrix_capture_->max_exponent())
                        throw std::runtime_error("Captured relation count differs from trusted setup");
                    matrix_capture_->finish();
                }
            }
            if constexpr (Stage == stage::stage2) {
                proof_->instance_sum = instance_sum_.export_limbs();
            }
            if constexpr (Stage == stage::stage5) { tests_->copy_to(*proof_); }
            if constexpr (Stage == stage::stage6) {
                linear_sampler_.shutdown();
                quadratic_sampler_.shutdown();
            }
        }
        LIGERO_LOG_DEBUG << "hybrid witness events: " << event_index_;
        LIGERO_LOG_DEBUG << "hybrid linear witnesses: " << this->linear_count_;
        LIGERO_LOG_DEBUG << "hybrid quadratic witnesses: " << this->quadratic_count_;
    }

private:
    bool records_randomness() const noexcept {
        if constexpr (Stage == stage::stage1) return matrix_capture_ != nullptr;
        return true;
    }

    void initialize_witness_rows() {
        executor_->powmod_init(32);
        values_.initialize(*executor_);
        coefficients_.initialize(*executor_, r_);
    }

    void event(uint32_t kind) {
        if constexpr (Stage == stage::extract) {
            output_layout_->push_back(kind);
        } else {
            if (event_index_ >= expected_layout_->size() ||
                (*expected_layout_)[event_index_] != kind) {
                throw std::runtime_error("Hybrid witness row schedule differs from trusted setup");
            }
        }
        ++event_index_;
    }

    void extract_witness(const witness_type& witness) {
        for (const auto& item : witness.rand()) {
            write_entry(item->exp, next_column_, item->coeff);
        }
        if (next_column_ == std::numeric_limits<uint32_t>::max()) {
            throw std::overflow_error("Hybrid witness column exceeds uint32");
        }
        ++next_column_;
    }

    void write_entry(uint32_t exponent, uint32_t column, const Field& coefficient) {
        matrix_ << exponent << '\t' << column << '\t' << coefficient << '\n';
        ++entry_count_;
        check_matrix();
    }

    void check_matrix() const {
        if (!matrix_) { throw std::runtime_error("Could not write hybrid matrix export"); }
    }

    webgpu_context* executor_ = nullptr;
    uint32_t logical_width_, padded_width_;
    randomness_pool_type randomness_pool_;
    const std::vector<uint32_t>* expected_layout_ = nullptr;
    std::vector<uint32_t>* output_layout_ = nullptr;
    extraction_info* extraction_info_ = nullptr;
    proof* proof_ = nullptr;
    detail::encoded_rows* cache_ = nullptr;
    detail::coefficient_matrix<Field>* matrix_capture_ = nullptr;
    size_t event_index_ = 0;
    uint32_t next_exponent_ = 1u, next_column_ = 1u;
    uint64_t entry_count_ = 0;
    bool finished_ = false;
    Field r_{}, instance_sum_{};
    std::filesystem::path matrix_path_, partial_path_;
    std::ofstream matrix_;
    preprocessing::detail::witness_value_matrix_rows<Field> values_;
    preprocessing::detail::witness_randomness_matrix_rows<Field> coefficients_;
    preprocessing::detail::chronological_witness_commitment<Hasher> commitment_;
    std::optional<detail::batched_commitment<Field, Hasher>> batched_commitment_;
    std::optional<detail::derived_rows<Field>> tests_;
    preprocessing::detail::sampler linear_sampler_, quadratic_sampler_;
};

} // namespace ligero::core::hybrid
