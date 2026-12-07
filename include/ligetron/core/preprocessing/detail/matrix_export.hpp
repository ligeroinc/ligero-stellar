#pragma once

#include <algorithm>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <utility>

namespace ligero::core::preprocessing::detail {

/** Streams the logical stage-0 COO entries without combining duplicates. */
template <typename Field>
class matrix_export {
public:
    explicit matrix_export(std::filesystem::path path)
        : path_(std::move(path)), partial_path_(path_.string() + ".partial"),
          output_(partial_path_, std::ios::out | std::ios::binary | std::ios::trunc) {
        output_ << "# ligetron-stage0-matrix-v1\n"
                << "# modulus\t" << Field::modulus() << '\n'
                << "# columns\trow_exponent\twitness_column\tcoefficient\n";
        check_output();
    }

    template <typename MatrixRow>
    void append(const MatrixRow& row) {
        for (const auto& entry : row) {
            output_ << entry->exp << '\t' << entry->col << '\t' << entry->coeff << '\n';
            max_exponent_ = std::max<uint64_t>(max_exponent_, entry->exp);
            max_column_ = std::max<uint64_t>(max_column_, entry->col);
            ++entries_;
        }
        check_output();
    }

    void finish(uint64_t rows, uint64_t columns, uint64_t entries) {
        // Backends finalize while their wire manager is destroyed. An aborted
        // execution must leave a .partial file, never a complete export.
        if (std::uncaught_exceptions() != 0) {
            return;
        }
        if (entries_ != entries || max_exponent_ > rows || columns == 0u ||
            max_column_ >= columns) {
            throw std::runtime_error("Inconsistent stage-0 matrix export dimensions");
        }
        output_ << "# complete\t" << rows << '\t' << columns << '\t' << entries_ << '\n';
        output_.close();
        check_output();
        // The destination is only replaced once all entries and final metadata
        // have been written successfully. Readers must require this trailer.
        std::filesystem::rename(partial_path_, path_);
    }

private:
    void check_output() const {
        if (!output_) {
            throw std::runtime_error("Could not write stage-0 matrix export: " +
                                     partial_path_.string());
        }
    }

    std::filesystem::path path_, partial_path_;
    std::ofstream output_;
    uint64_t entries_ = 0u;
    uint64_t max_exponent_ = 0u;
    uint64_t max_column_ = 0u;
};

} // namespace ligero::core::preprocessing::detail
