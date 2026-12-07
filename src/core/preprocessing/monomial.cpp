#include <ostream>

#include <ligetron/core/preprocessing/monomial.hpp>

namespace ligero::core::preprocessing {

inline std::ostream& operator<<(std::ostream& os, zero_monomial) { return os; }

void monic_monomial::reset() {
    exp       = 0;
    col       = 1;
    exp_count = 1;
    col_count = 1;
}

inline std::ostream& operator<<(std::ostream& os, const monic_monomial& r) {
    os << "r^" << r.exp;
    return os;
}

} // namespace ligero::core::preprocessing
