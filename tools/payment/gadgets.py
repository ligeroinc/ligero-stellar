"""Original BN254 Poseidon1 and legacy BabyJubjub payment gadgets.

These deliberately preserve legacy eligibility verification. They do not use
the strict normalized BabyJubjub/Poseidon2 owner-signature convention.
"""
from source import poseidon1_constants

FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617
JJ_A, JJ_D = 168700, 168696
JJ_G = (995203441582195749578291179787384436505546430278305826713579947235728471134,
        5472060717959818805561601436314318772137091100104008585924551046643952123905)


def native_p1(a, b):
    rc, mds = poseidon1_constants()
    state = [0, a % FR, b % FR]
    for round_index in range(65):
        state = [(state[i]+rc[3*round_index+i]) % FR for i in range(3)]
        for i in range(3 if round_index < 4 or round_index >= 61 else 1):
            state[i] = pow(state[i], 5, FR)
        state = [sum(mds[3*i+j]*state[j] for j in range(3)) % FR for i in range(3)]
    return state[0]


def native_fold(values):
    if not values:
        raise ValueError('Empty Poseidon1 fold')
    out = native_p1(values[0], values[1] if len(values)>1 else 0)
    for value in values[2:]:out = native_p1(out, value)
    return out


def p1(c, a, b):
    rc, mds = poseidon1_constants()
    state = [0, a, b]
    for round_index in range(65):
        state = [state[i]+rc[3*round_index+i] for i in range(3)]
        for i in range(3 if round_index < 4 or round_index >= 61 else 1):
            square = c.product(state[i], state[i])
            fourth = c.product(square, square)
            state[i] = c.product(fourth, state[i])
        state = [c.linear(sum(mds[3*i+j]*state[j] for j in range(3))) for i in range(3)]
    return state[0]


def fold(c, values):
    if not values:raise ValueError('Empty Poseidon1 fold')
    out = p1(c, values[0], values[1] if len(values)>1 else 0)
    for value in values[2:]:out = p1(c, out, value)
    return out


def bits(c, value, width):
    number = c.value(value)
    if not 0 <= number < 1 << width:
        raise ValueError('Payment value exceeds fixed bit width')
    out = [c.boolean((number >> i) & 1) for i in range(width)]
    c.eqlin(value-sum(bit*(1 << i) for i, bit in enumerate(out)))
    return out


def canonical_bits(c, value):
    """Unique 254-bit encoding, including an explicit integer bound < Fr."""
    if not 0 <= c.value(value) < FR:
        raise ValueError('Noncanonical payment scalar')
    out = bits(c, value, 254)
    equal_prefix = 1
    bound = FR-1
    for i in range(253, -1, -1):
        if (bound >> i) & 1:
            equal_prefix = c.product(equal_prefix, out[i])
        else:
            c.eqprod(equal_prefix, out[i], 0)
    return out


def assert_less(c, a, b):
    """Canonical integer comparison; a modular field subtraction is insufficient."""
    av, bv = c.value(a), c.value(b)
    if not 0 <= av < bv < FR:raise ValueError('Payment strict comparison failed')
    aa, bb = canonical_bits(c, a), canonical_bits(c, b)
    delta = c.wire(bv-av-1)
    dd = bits(c, delta, 254)
    def limb(values, begin, end):return sum(values[i]*(1 << (i-begin)) for i in range(begin,end))
    carry_value = ((av & ((1 << 128)-1))+((bv-av-1) & ((1 << 128)-1))+1) >> 128
    carry = c.boolean(carry_value)
    c.eqlin(limb(aa,0,128)+limb(dd,0,128)+1-limb(bb,0,128)-(1 << 128)*carry)
    c.eqlin(limb(aa,128,254)+limb(dd,128,254)+carry-limb(bb,128,254))


def point_add(c, a, b):
    xx = c.product(a[0], b[0]); yy = c.product(a[1], b[1])
    xy = c.product(a[0], b[1]); yx = c.product(a[1], b[0])
    lam = c.product(xx, yy)*JJ_D
    nx, ny = xy+yx, yy-JJ_A*xx
    dx, dy = 1+lam, 1-lam
    x = c.wire(c.value(nx)*pow(c.value(dx) % FR, -1, FR) % FR)
    y = c.wire(c.value(ny)*pow(c.value(dy) % FR, -1, FR) % FR)
    c.eqprod(x, dx, nx); c.eqprod(y, dy, ny)
    return x, y


def select(c, bit, a, b):
    return tuple(c.linear(x+c.product(bit,y-x)) for x,y in zip(a,b))


def scalar_mul(c, point, scalar):
    scalar_bits = canonical_bits(c, scalar)
    w0, w1 = (0,1), point
    w2 = point_add(c, point, point)
    w3 = point_add(c, point, w2)
    def window(i):
        low = select(c, scalar_bits[i], w0, w1)
        high = select(c, scalar_bits[i], w2, w3)
        return select(c, scalar_bits[i+1], low, high)
    acc = window(252)
    for i in range(250, -1, -2):
        acc = point_add(c, acc, acc)
        acc = point_add(c, acc, acc)
        acc = point_add(c, acc, window(i))
    return acc


def legacy_eddsa(c, signature, key, message):
    rx, ry, scalar = signature
    challenge = fold(c, [rx, ry, key[0], key[1], message])
    lhs = scalar_mul(c, JJ_G, scalar)
    rhs = point_add(c, (rx, ry), scalar_mul(c, key, challenge))
    c.eqlin(lhs[0]-rhs[0]); c.eqlin(lhs[1]-rhs[1])
