#include <ligetron/core/hybrid/detail/coefficient_matrix.hpp>
#include <ligetron/ff/bn254fr.hpp>

#include <array>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <vector>

namespace {
using F = ligero::ff::bn254fr;
using Matrix = ligero::core::hybrid::detail::coefficient_matrix<F>;
struct term { uint32_t exp; F coeff; };
using column = std::vector<std::shared_ptr<term>>;

void require(bool condition, const char* description) {
    if (!condition) throw std::runtime_error(description);
}

template <typename Function>
void require_throws(Function function, const char* description) {
    try { function(); }
    catch (const std::exception&) { return; }
    throw std::runtime_error(description);
}

void check_arithmetic() {
    const F large{"154900000000000000000000000000000000000000000000000000000000007"};
    const std::array<column, 4> columns = {{
        {std::make_shared<term>(0u, F{1u}), std::make_shared<term>(7u, F{1u}),
         std::make_shared<term>(7u, F{1u}), std::make_shared<term>(7u, -F{1u}),
         std::make_shared<term>(2u, large), std::make_shared<term>(2u, -large)},
        {}, // The padded/unused column is retained.
        {std::make_shared<term>(7u, -F{4u}), std::make_shared<term>(3u, large)},
        {std::make_shared<term>(0u, F{0u})},
    }};
    Matrix matrix(5u, 7u, 12u);
    matrix.add_affine(0u, F{5u});
    matrix.add_affine(7u, -F{1u});
    matrix.add_affine(4u, F{0u});
    for (const auto& entries : columns) matrix.append_column(entries);
    matrix.finish();
    require(matrix.raw_entry_count() == 12u, "wrong raw term count");
    require(matrix.stored_entry_count() == 10u, "zero terms were not omitted");
    require(matrix.general_coefficient_count() == 5u, "wrong general coefficient count");
    for (const F r : {F{0u}, F{1u}, -F{1u}, F{1717u}}) {
        const auto sequential = matrix.evaluate(r, 1);
        const auto parallel = matrix.evaluate(r, 4);
        require(sequential == parallel, "parallel coefficient evaluation differs");
        require(sequential == matrix.evaluate(r, std::numeric_limits<size_t>::max()),
                "bounded worker evaluation differs");
        F power;
        F::powm_ui(power, r, 7u);
        require(sequential[0] == F{5u} - power, "incorrect affine column");
        for (size_t j = 0; j < columns.size(); ++j) {
            F expected;
            for (const auto& item : columns[j]) {
                F::powm_ui(power, r, item->exp);
                expected += power * item->coeff;
            }
            require(sequential[j + 1] == expected, "coefficient differs from direct powers");
        }
    }
    require_throws([&] { matrix.add_affine(0u, F{1u}); }, "mutation after finalization accepted");
    require_throws([&] { matrix.append_column(column{}); }, "column after finalization accepted");
}

void check_boundaries() {
    require_throws([] { Matrix matrix(0, 0); }, "zero columns accepted");
    Matrix constant(1, 0);
    constant.add_affine(0, F{19u});
    constant.finish();
    require(constant.evaluate(F{0u}) == std::vector<F>{F{19u}}, "constant relation failed");

    Matrix incomplete(2, 3);
    require_throws([&] { incomplete.finish(); }, "incomplete column schedule accepted");
    require_throws([&] { incomplete.evaluate(F{2u}); }, "unfinished evaluation accepted");
    require_throws([&] { incomplete.add_affine(4u, F{1u}); }, "large exponent accepted");
    F noncanonical;
    noncanonical.data() = F::modulus();
    require_throws([&] { incomplete.add_affine(0u, noncanonical); }, "noncanonical coefficient accepted");
    incomplete.append_column(column{});
    require_throws([&] { incomplete.append_column(column{}); }, "extra column accepted");
    incomplete.finish();
    require(incomplete.evaluate(F{2u}) == std::vector<F>(2), "empty columns were not zero");

    Matrix limited(1, 1, 1);
    limited.add_affine(1, F{0u});
    require_throws([&] { limited.add_affine(1, F{1u}); }, "raw entry limit ignored for zero terms");

    // Exercise automatic worker selection and power/column chunk boundaries.
    constexpr uint32_t count = 20003;
    Matrix larger(count + 1, count, count);
    for (uint32_t i = 1; i <= count; ++i)
        larger.append_column(column{std::make_shared<term>(i, i % 2 ? F{1u} : -F{1u})});
    larger.finish();
    require(larger.evaluate(F{13u}) == larger.evaluate(F{13u}, 1), "automatic parallel chunks differ");
}
} // namespace

int main() {
    try {
        check_arithmetic();
        check_boundaries();
        std::cout << "hybrid coefficient matrix tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
