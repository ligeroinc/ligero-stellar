#include <ligetron/ntt/root_of_unity.hpp>

namespace ligero::ff {
namespace bn254 {

// BN254 first primitive P-1 th root
// Use primitive root  = 7;
// BN254 second primitive P-1 th root = 7^t where t = 2^61 - 1
// `t` must be coprime to P-1 and larger than 2^28 to make sure no information
// leak in NTT
const ntt::root_of_unity<bn254fr>
    message_root(bn254fr("17486951776886619430231463374828038867407232387696010"
                         "73607632802312037301404"),
                 28);

const ntt::root_of_unity<bn254fr>
    codeword_root(bn254fr("2037444462055058054189478067370099086220733342011840"
                          "546702672064072905551290"),
                  28);

} // namespace bn254
} // namespace ligero::ff
