#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <fstream>
#include <sstream>
#include <filesystem>
#include <limits>
#include <span>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#include <ligetron/ff/concepts.hpp>
#include <ligetron/ff/field_traits.hpp>

namespace ligero::core::hybrid::detail {

/**
 * The fixed sparse relation captured in chronological witness-column order.
 * Affine terms form column zero. Repeated coordinates remain additive, and
 * empty/padded witness columns still occupy a column. No witness values are
 * retained here.
 *
 * Most coefficients are +/-1. Store those implicitly; other coefficients use
 * canonical fixed-width limbs, avoiding a GMP allocation for every term.
 */
template <ff::FiniteField Field>
class coefficient_matrix {
public:
    using coefficient_limbs =
        std::array<uint64_t, ff::field_traits<Field>::num_u64_limbs>;

    explicit coefficient_matrix(
        uint32_t columns, uint32_t max_exponent,
        uint64_t max_entries = std::numeric_limits<uint64_t>::max())
        : columns_(columns), max_exponent_(max_exponent), max_entries_(max_entries),
          minus_one_(-Field{1u}) {
        if (!columns_) throw std::invalid_argument("Coefficient matrix has no affine column");
        offsets_.reserve(columns_);
        offsets_.push_back(0);
        terms_.reserve(std::min<uint64_t>(columns_, max_entries_));
    }

    void add_affine(uint32_t exponent, const Field& coefficient) {
        require_collecting();
        append_term(affine_, exponent, coefficient);
    }

    template <typename RandomnessRange>
    void append_column(const RandomnessRange& randomness) {
        require_collecting();
        if (offsets_.size() >= columns_)
            throw std::runtime_error("Coefficient matrix has too many witness columns");
        for (const auto& term : randomness) append_term(terms_, term->exp, term->coeff);
        offsets_.push_back(terms_.size());
    }

    void finish() {
        if (offsets_.size() != columns_)
            throw std::runtime_error("Coefficient matrix witness columns ended early");
        finished_ = true;
    }

    // Fixed-A preprocessing: read and index the exported matrix once, before
    // any witness-dependent timing or transcript challenge exists.
    static coefficient_matrix load_tsv(const std::filesystem::path& path,
                                       uint32_t columns, uint32_t max_exponent) {
        coefficient_matrix result(columns, max_exponent);
        std::ifstream input(path);
        if (!input) throw std::runtime_error("Cannot open fixed matrix");
        struct located { uint32_t column; entry term; };
        std::vector<located> entries;
        std::vector<size_t> counts(columns);
        std::string line;
        bool complete = false;
        while (std::getline(input, line)) {
            if (line.empty()) continue;
            if (line[0] == '#') {
                if (line.starts_with("# complete\t")) {
                    std::istringstream summary(line.substr(11));
                    uint64_t rows, cols, terms;
                    if (!(summary >> rows >> cols >> terms) || rows != max_exponent || cols != columns || terms != result.raw_entries_)
                        throw std::runtime_error("Fixed matrix completion metadata mismatch");
                    complete = true;
                }
                continue;
            }
            if (complete) throw std::runtime_error("Data after fixed matrix footer");
            const auto first = line.find('\t'), second = line.find('\t', first + 1);
            if (first == std::string::npos || second == std::string::npos)
                throw std::runtime_error("Malformed fixed matrix entry");
            const auto row = std::stoul(line.substr(0, first)), col = std::stoul(line.substr(first + 1, second-first-1));
            if (row > max_exponent || col >= columns) throw std::runtime_error("Fixed matrix index outside relation");
            Field value;
            if (value.data().set_str(line.substr(second + 1), 10) != 0)
                throw std::runtime_error("Invalid fixed matrix coefficient");
            if (col == 0) result.append_term(result.affine_, row, value);
            else {
                const auto previous = result.terms_.size();
                result.append_term(result.terms_, row, value);
                if (result.terms_.size() != previous) {
                    entries.push_back({static_cast<uint32_t>(col), result.terms_.back()});
                    result.terms_.pop_back(); ++counts[col];
                }
            }
        }
        if (!input.eof() || !complete) throw std::runtime_error("Incomplete fixed matrix");
        result.offsets_.assign(columns, 0);
        for (size_t col = 1; col < columns; ++col) result.offsets_[col] = result.offsets_[col-1] + counts[col];
        result.terms_.resize(entries.size());
        auto cursor = result.offsets_;
        for (const auto& located : entries) result.terms_[cursor[located.column-1]++] = located.term;
        result.finished_ = true;
        return result;
    }

    // Return b[j] = sum_i A[i,j] r^i. Generate every power once, with independent
    // contiguous chunks, then reduce columns in parallel without shared writes.
    // workers == 0 chooses hardware concurrency, with a minimum chunk size.
    std::vector<Field> evaluate(const Field& r, size_t workers = 0) const {
        if (!finished_) throw std::runtime_error("Coefficient matrix is incomplete");
        const size_t power_count = size_t(max_exponent_) + 1u;
        std::vector<Field> powers(power_count);
        parallel_chunks(power_count, workers, [&](size_t begin, size_t end) {
            Field::powm_ui(powers[begin], r, static_cast<uint32_t>(begin));
            for (size_t i = begin + 1; i < end; ++i)
                Field::mul(powers[i], powers[i - 1], r);
        });

        std::vector<Field> result(columns_);
        parallel_chunks(columns_, workers, [&](size_t begin, size_t end) {
            Field coefficient, product;
            for (size_t column = begin; column < end; ++column) {
                auto& output = result[column];
                const auto entries = column == 0
                    ? std::span<const entry>(affine_)
                    : std::span<const entry>(terms_).subspan(
                          offsets_[column - 1], offsets_[column] - offsets_[column - 1]);
                for (const auto& term : entries) {
                    const auto& power = powers[term.exponent];
                    if (term.coefficient == 0) {
                        Field::add(output, output, power);
                    } else if (term.coefficient == 1) {
                        Field::sub(output, output, power);
                    } else {
                        coefficient.import_limbs(std::span<const uint64_t>(
                            general_coefficients_[term.coefficient - 2u]));
                        Field::mul(product, coefficient, power);
                        Field::add(output, output, product);
                    }
                }
            }
        });
        return result;
    }

    uint32_t columns() const noexcept { return columns_; }
    uint32_t max_exponent() const noexcept { return max_exponent_; }
    uint64_t raw_entry_count() const noexcept { return raw_entries_; }
    size_t stored_entry_count() const noexcept { return terms_.size() + affine_.size(); }
    size_t general_coefficient_count() const noexcept { return general_coefficients_.size(); }
    // Exact reserved payload, excluding the small vector objects and allocator
    // metadata. Evaluation's temporary powers and result are separate.
    size_t storage_bytes() const noexcept {
        return (terms_.capacity() + affine_.capacity()) * sizeof(entry) +
               offsets_.capacity() * sizeof(size_t) +
               general_coefficients_.capacity() * sizeof(coefficient_limbs);
    }

private:
    struct entry {
        uint32_t exponent;
        uint32_t coefficient; // 0: +1; 1: -1; >=2: general coefficient index + 2.
    };

    void require_collecting() const {
        if (finished_) throw std::logic_error("Coefficient matrix already finalized");
    }

    void append_term(std::vector<entry>& target, uint32_t exponent, const Field& coefficient) {
        if (exponent > max_exponent_)
            throw std::runtime_error("Coefficient exponent exceeds trusted relation");
        if (raw_entries_ == max_entries_)
            throw std::runtime_error("Coefficient entry count exceeds configured limit");
        if (coefficient.data() < 0 || coefficient.data() >= Field::modulus())
            throw std::invalid_argument("Coefficient is not a canonical field element");
        ++raw_entries_;
        if (coefficient == 0u) return;
        if (coefficient == 1u) {
            target.push_back({exponent, 0u});
        } else if (coefficient == minus_one_) {
            target.push_back({exponent, 1u});
        } else {
            if (general_coefficients_.size() >= std::numeric_limits<uint32_t>::max() - 1u)
                throw std::overflow_error("Too many general sparse coefficients");
            coefficient_limbs limbs{};
            coefficient.export_limbs(std::span<uint64_t>(limbs));
            const auto selector = static_cast<uint32_t>(general_coefficients_.size()) + 2u;
            general_coefficients_.push_back(limbs);
            target.push_back({exponent, selector});
        }
    }

    template <typename Function>
    static void parallel_chunks(size_t count, size_t requested, Function function) {
        if (!count) return;
        const size_t hardware = std::max(1u, std::thread::hardware_concurrency());
        const size_t workers = std::min(count, requested ? std::min(requested, hardware)
            : std::min(hardware, std::max<size_t>(1, count / 4096u)));
        if (workers == 1) { function(0, count); return; }
        std::vector<std::exception_ptr> failures(workers);
        std::vector<std::jthread> threads;
        threads.reserve(workers);
        size_t begin = 0;
        for (size_t worker = 0; worker < workers; ++worker) {
            const size_t length = count / workers + (worker < count % workers);
            const size_t end = begin + length;
            threads.emplace_back([&, worker, begin, end] {
                try { function(begin, end); }
                catch (...) { failures[worker] = std::current_exception(); }
            });
            begin = end;
        }
        threads.clear(); // Join before inspecting results or rethrowing errors.
        for (const auto& failure : failures) if (failure) std::rethrow_exception(failure);
    }

    uint32_t columns_, max_exponent_;
    uint64_t max_entries_, raw_entries_ = 0;
    Field minus_one_;
    bool finished_ = false;
    std::vector<entry> terms_, affine_;
    std::vector<size_t> offsets_;
    std::vector<coefficient_limbs> general_coefficients_;
};

} // namespace ligero::core::hybrid::detail
