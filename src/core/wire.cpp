#include <ligetron/core/wire.hpp>

namespace ligero::core {

wire_family common_family_of(wire_family a, wire_family b) {
    // If either 'a' or 'b' is Witness, the result is Witness.
    if (a == wire_family::Witness || b == wire_family::Witness) {
        return wire_family::Witness;
    }

    // Only if both are Instance, the result is Instance.
    return wire_family::Instance;
}

} // namespace ligero::core
