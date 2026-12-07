#include <ligetron/core/hybrid/backend.hpp>
#include <ligetron/core/wire_manager.hpp>
#include <ligetron/ff/bn254fr.hpp>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>

namespace h = ligero::core::hybrid;
using F = ligero::ff::bn254fr;
using B = h::backend<F, h::stage::extract>;

namespace {

void require(bool condition, const char* message) {
    if (!condition) { throw std::runtime_error(message); }
}

std::string read(const std::filesystem::path& path) {
    std::ifstream file(path);
    require(static_cast<bool>(file), "matrix export not created");
    return {std::istreambuf_iterator<char>(file), {}};
}

std::string extract_fixture(const std::filesystem::path& path, uint32_t witness_value) {
    std::vector<uint32_t> layout;
    h::extraction_info info;
    {
        B backend(2, 4, path, layout, info);
        auto x = backend.acquire_witness();
        auto y = backend.acquire_witness();
        x->val() = witness_value;
        y->val() = 2u * witness_value - 2u;
        auto r = backend.derive_linear_randomness();
        backend.apply_randomness(*x, *r, ligero::util::sign::positive());
        backend.apply_randomness(*x, *r, ligero::util::sign::positive());
        backend.apply_randomness(*y, *r, ligero::util::sign::negative());
        B::instance_type two;
        two = 2u;
        backend.apply_randomness(two, *r, ligero::util::sign::negative());
        B::linear_witness_matrix_row linear;
        linear.push_back(std::move(x));
        linear.push_back(std::move(y));
        backend.process_linear(linear);
        linear.clear();
        r.reset();

        auto left = backend.acquire_witness();
        auto right = backend.acquire_witness();
        auto product = backend.acquire_witness();
        left->val() = 3u;
        right->val() = 4u;
        product->val() = 12u;
        auto r2 = backend.derive_linear_randomness();
        backend.apply_randomness(*left, *r2, ligero::util::sign::positive());
        backend.apply_randomness(*right, *r2, ligero::util::sign::positive());
        backend.apply_randomness(*product, *r2, ligero::util::sign::negative());
        B::instance_type five;
        five = 5u;
        backend.apply_randomness(five, *r2, ligero::util::sign::positive());
        B::quadratic_witness_matrix_rows quadratic;
        quadratic.emplace_back(std::move(left), std::move(right), std::move(product));
        backend.process_quadratic(quadratic);
        quadratic.clear();
        r2.reset();
        backend.finalize();
    }
    require(layout == std::vector<uint32_t>({1, 3}), "wrong chronological row layout");
    require(info.relation_rows == 2 && info.columns == 9 && info.entries == 8,
            "wrong matrix dimensions or entry total");
    std::ostringstream expected;
    expected << "# ligetron-stage0-matrix-v1\n# modulus\t" << F::modulus()
             << "\n# columns\trow_exponent\twitness_column\tcoefficient\n"
             << "1\t0\t" << -F{2u} << '\n'
             << "1\t1\t1\n1\t1\t1\n1\t2\t" << -F{1u}
             << "\n2\t0\t5\n2\t3\t1\n2\t5\t1\n2\t7\t" << -F{1u}
             << "\n# complete\t2\t9\t8\n";
    const std::string actual = read(path);
    require(actual == expected.str(), "incorrect affine/duplicate/quadratic extraction");
    return actual;
}

// A failed VM run destroys wire_manager while an exception is active. It
// must neither publish a complete matrix nor throw from finalization again.
void check_interrupted_export(const std::filesystem::path& path) {
    std::vector<uint32_t> layout;
    h::extraction_info info;
    bool caught = false;
    try {
        ligero::core::wire_manager<B> manager(2u, 4u, path, layout, info);
        throw std::runtime_error("deliberate VM failure");
    } catch (const std::runtime_error&) {
        caught = true;
    }
    require(caught, "original failure was not propagated");
    require(!std::filesystem::exists(path), "interrupted extraction published a matrix");
    require(std::filesystem::exists(path.string() + ".partial"),
            "interrupted extraction did not retain partial output");
    require(info.columns == 0 && info.relation_rows == 0 && info.entries == 0,
            "interrupted extraction finalized metadata");
}

} // namespace

int main() {
    const auto unique = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto folder = std::filesystem::temp_directory_path() /
                        ("ligetron-hybrid-extract-" + std::to_string(unique));
    try {
        std::filesystem::create_directory(folder);
        const auto first = extract_fixture(folder / "first.tsv", 5u);
        const auto second = extract_fixture(folder / "second.tsv", 7u);
        require(first == second, "private witness values changed matrix coefficients");
        check_interrupted_export(folder / "interrupted.tsv");
        std::filesystem::remove_all(folder);
        std::cout << "hybrid CPU extraction tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::filesystem::remove_all(folder);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
