"""Private payment authorization bindings for the reusable BN254 LCIR adapter.

EIP-191 signs exactly the 32-byte canonical big-endian encoding of the payment
field digest. Keccak uses Ethereum's 0x01 suffix, not SHA3's 0x06 suffix. The bit
permutation follows the independently tested ligero-prover payment/auth.py
implementation; this module deliberately imports no signature emitter.

All topology decisions depend on public dimensions or Python literal constants,
never on a witness value. It supports both CompileCircuit and WitnessCircuit.
Existing signature LCIR modules are composed separately by their fixed wire IDs.
"""
from dataclasses import dataclass
import hashlib

BN254_FR = 21888242871839275222246405745257275088548364400416034343698204186575808495617

_ROT = ((0, 36, 3, 41, 18), (1, 44, 10, 45, 2),
        (62, 6, 43, 15, 61), (28, 55, 25, 21, 56),
        (27, 20, 39, 8, 14))
_RC = (0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
       0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
       0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
       0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
       0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
       0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
       0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
       0x8000000000008080, 0x0000000080000001, 0x8000000080008008)
EIP191_PREFIX = b'\x19Ethereum Signed Message:\n32'
STELLAR_PREFIX = b'Stellar Signed Message:\n'

_SHA256_IV = (0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
              0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19)
_SHA256_K = (
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2)



def constant_bytes(data):
    return [[(byte >> bit) & 1 for bit in range(8)] for byte in data]


def bytes_value(c, byte_bits):
    return bytes(sum(c.value(bit) << j for j, bit in enumerate(byte))
                 for byte in byte_bits)


def _constant(bit):
    # Do not inspect Expr.terms: an online Value has no symbolic structure.
    # Folding only literal integers preserves the offline allocation plan.
    if isinstance(bit, int):
        if bit not in (0, 1):
            raise ValueError('Non-Boolean constant')
        return bit
    return None


def _xor(c, a, b):
    av, bv = _constant(a), _constant(b)
    if av is not None:
        return b if not av else 1-b
    if bv is not None:
        return a if not bv else 1-a
    return c.linear(a+b-2*c.product(a, b))


def _and(c, a, b):
    av, bv = _constant(a), _constant(b)
    if av is not None:
        return b if av else 0
    if bv is not None:
        return a if bv else 0
    return c.product(a, b)


def bounded_bits(c, wire, width):
    """Little-endian bits with an injective narrow integer-to-field binding."""
    if not 0 < width or (1 << width) >= c.p:
        raise ValueError('Bit range must be injective in the native field')
    value = c.value(wire)
    if not 0 <= value < (1 << width):
        raise ValueError('Input exceeds its bit width')
    bits = [c.boolean((value >> i) & 1) for i in range(width)]
    c.eqlin(wire-sum(bit*(1 << i) for i, bit in enumerate(bits)))
    return bits


def canonical_field_bits(c, wire):
    """Return 256 LE bits of a canonical BN254 scalar, including two zero bits.

    A 254-bit reconstruction alone permits the aliases x+p. The bounded
    complement and Boolean carry chain prove the integer identity x+d=p-1,
    excluding those aliases before using the bits as Keccak message bytes.
    """
    if c.p != BN254_FR:
        raise ValueError('Payment authorization requires BN254 Fr')
    value = c.value(wire)
    if not 0 <= value < c.p:
        raise ValueError('Noncanonical payment digest')
    width = c.p.bit_length()
    bits = [c.boolean((value >> i) & 1) for i in range(width)]
    complement = c.p-1-value
    other = [c.boolean((complement >> i) & 1) for i in range(width)]
    carry = 0
    for i in range(width):
        total = c.value(bits[i])+c.value(other[i])+c.value(carry)
        nxt = c.boolean(total >> 1) if i+1 < width else 0
        c.eqlin(bits[i]+other[i]+carry-((c.p-1) >> i & 1)-2*nxt)
        carry = nxt
    c.eqlin(wire-sum(bit*(1 << i) for i, bit in enumerate(bits)))
    return bits+[0]*(256-width)


def limbs86_from_bits(c, bits):
    """Materialize 3 LE radix-2^86 limbs of already Boolean 256-bit input."""
    if len(bits) != 256:
        raise ValueError('Signature input must contain 256 bits')
    return tuple(c.linear(sum(bit*(1 << j) for j, bit in enumerate(bits[i:i+86])))
                 for i in range(0, 256, 86))


def coordinate_limbs86(c, high128, low128):
    """Link one private owner coordinate [high128,low128] to secp module limbs.

    Each 128-bit source limb is separately range-checked. A single 256-bit field
    equation would only constrain the coordinate modulo Fr and is insufficient.
    Curve/modulus validation remains in the existing signature module.
    """
    low = bounded_bits(c, low128, 128)
    high = bounded_bits(c, high128, 128)
    return limbs86_from_bits(c, low+high)


def owner_signature_links(c, owner_limbs):
    """Return Qx/Qy limb lists for owner [xhi,xlo,yhi,ylo]."""
    if len(owner_limbs) != 4:
        raise ValueError('Owner must contain four high/low 128-bit limbs')
    return {'Qx': coordinate_limbs86(c, owner_limbs[0], owner_limbs[1]),
            'Qy': coordinate_limbs86(c, owner_limbs[2], owner_limbs[3])}


@dataclass(frozen=True)
class AuthorizationDigest:
    """Keccak digest: byte-order bits, integer-order bits, and secp limb wires."""
    byte_bits: tuple
    bits: tuple
    limbs: tuple
    digest: bytes

    @property
    def v(self):
        return int.from_bytes(self.digest, 'big')


def eip191_digest(c, auth_digest_field_wire):
    """Fully constrain personal_sign(canonical_BE32(auth_digest_field_wire))."""
    bits = canonical_field_bits(c, auth_digest_field_wire)
    message = [bits[i:i+8] for i in range(0, 256, 8)][::-1]
    output = keccak256(c, constant_bytes(EIP191_PREFIX)+message)
    integer_bits = tuple(bit for byte in reversed(output) for bit in byte)
    return AuthorizationDigest(tuple(tuple(byte) for byte in output), integer_bits,
                               limbs86_from_bits(c, integer_bits), bytes_value(c, output))


def eip191_reference(auth_digest):
    if not isinstance(auth_digest, int) or not 0 <= auth_digest < BN254_FR:
        raise ValueError('Noncanonical payment digest')
    return keccak256_reference(EIP191_PREFIX+auth_digest.to_bytes(32, 'big'))


def _sha_word(value):
    return [(value >> i) & 1 for i in range(32)]


def _sha_add(c, *words):
    """Constrain integer addition modulo 2^32, with bounded integer carry."""
    total = sum(sum(c.value(bit) << i for i,bit in enumerate(word)) for word in words)
    if all(isinstance(bit,int) for word in words for bit in word):
        return _sha_word(total & 0xffffffff)
    output = [c.boolean((total >> i) & 1) for i in range(32)]
    carry = [c.boolean((total >> (32+i)) & 1) for i in range((len(words)-1).bit_length())]
    c.eqlin(sum(sum(bit*(1 << i) for i,bit in enumerate(word)) for word in words)
            -sum(bit*(1 << i) for i,bit in enumerate(output))
            -sum(bit*(1 << (32+i)) for i,bit in enumerate(carry)))
    return output


def _sha_sigma(c, word, rotations, shift=None):
    transformed = [[word[(i+r)%32] for i in range(32)] for r in rotations]
    if shift is not None:transformed.append(word[shift:]+[0]*shift)
    result=transformed[0]
    for other in transformed[1:]:result=[_xor(c,a,b) for a,b in zip(result,other)]
    return result


def sha256(c, byte_bits):
    """SHA-256 over fixed-length bytes, represented as eight LE bits each."""
    if any(len(byte)!=8 for byte in byte_bits):raise ValueError('Each byte must have eight bits')
    for byte in byte_bits:
        for bit in byte:
            if _constant(bit) is None:c.eqprod(bit,bit,bit)
    length=len(byte_bits)
    padded=[list(byte) for byte in byte_bits]+constant_bytes(b'\x80')
    padded+=constant_bytes(bytes((56-(length+1)%64)%64)+(length*8).to_bytes(8,'big'))
    state=[_sha_word(x) for x in _SHA256_IV]
    for start in range(0,len(padded),64):
        words=[sum(padded[start+i:start+i+4][::-1],[]) for i in range(0,64,4)]
        for i in range(16,64):
            words.append(_sha_add(c,words[i-16],_sha_sigma(c,words[i-15],(7,18),3),
                                 words[i-7],_sha_sigma(c,words[i-2],(17,19),10)))
        a,b,cc,d,e,f,g,h=state
        for i,k in enumerate(_SHA256_K):
            choice=[_xor(c,_and(c,x,y),_and(c,1-x,z)) for x,y,z in zip(e,f,g)]
            majority=[]
            for x,y,z in zip(a,b,cc):
                xy=_and(c,x,y)
                majority.append(_xor(c,xy,_and(c,z,_xor(c,x,y))))
            t1=_sha_add(c,h,_sha_sigma(c,e,(6,11,25)),choice,_sha_word(k),words[i])
            t2=_sha_add(c,_sha_sigma(c,a,(2,13,22)),majority)
            a,b,cc,d,e,f,g,h=_sha_add(c,t1,t2),a,b,cc,_sha_add(c,d,t1),e,f,g
        state=[_sha_add(c,x,y) for x,y in zip(state,(a,b,cc,d,e,f,g,h))]
    return [word[i:i+8] for word in state for i in (24,16,8,0)]


def stellar_reference(auth_digest):
    if type(auth_digest) is not int or not 0 <= auth_digest < BN254_FR:
        raise ValueError('Noncanonical payment digest')
    return hashlib.sha256(STELLAR_PREFIX+f'{auth_digest:064x}'.encode('ascii')).digest()


def stellar_digest(c, auth_digest_field_wire):
    """Bind the Stellar scheme-2 SHA256 message to the canonical payment digest.

    The 64 hexadecimal ASCII digits are lowercase and include all leading zeros.
    Ed25519 internally applies SHA512; this function supplies its 32 message bytes.
    Returned limbs are raw-message LE128 limbs for the signature module.
    """
    bits=canonical_field_bits(c,auth_digest_field_wire)
    encoded=[]
    for offset in range(252,-1,-4):
        nibble=bits[offset:offset+4]
        letter=_and(c,nibble[3],1-_and(c,1-nibble[2],1-nibble[1]))
        byte=c.linear(48+sum(bit*(1<<i) for i,bit in enumerate(nibble))+39*letter)
        encoded.append(bounded_bits(c,byte,8))
    output=sha256(c,constant_bytes(STELLAR_PREFIX)+encoded)
    integer_bits=tuple(bit for byte in output for bit in byte)
    limbs=tuple(c.linear(sum(bit*(1<<j) for j,bit in enumerate(integer_bits[i:i+128])))
                for i in (0,128))
    return AuthorizationDigest(tuple(tuple(byte) for byte in output),integer_bits,limbs,bytes_value(c,output))

def _permutation(c, state):
    for rc in _RC:
        parity = []
        for x in range(5):
            column = state[x][:]
            for y in range(1, 5):
                column = [_xor(c, a, b) for a, b in zip(column, state[x+5*y])]
            parity.append(column)
        delta = [[_xor(c, parity[(x-1) % 5][j], parity[(x+1) % 5][(j-1) % 64])
                  for j in range(64)] for x in range(5)]
        lanes = [[_xor(c, bit, delta[index % 5][j]) for j, bit in enumerate(lane)]
                 for index, lane in enumerate(state)]
        moved = [None]*25
        for x in range(5):
            for y in range(5):
                lane = lanes[x+5*y]
                moved[y+5*((2*x+3*y) % 5)] = [lane[(j-_ROT[x][y]) % 64] for j in range(64)]
        state = [[_xor(c, moved[x+5*y][j],
                       _and(c, 1-moved[(x+1) % 5+5*y][j], moved[(x+2) % 5+5*y][j]))
                  for j in range(64)] for y in range(5) for x in range(5)]
        state[0] = [_xor(c, bit, (rc >> j) & 1) for j, bit in enumerate(state[0])]
    return state


def keccak256(c, byte_bits):
    """Constrain Keccak-256 of any fixed-length byte message (136-byte rate)."""
    if any(len(byte) != 8 for byte in byte_bits):
        raise ValueError('Each byte must have eight bits')
    for byte in byte_bits:
        for bit in byte:
            if _constant(bit) is None:
                c.eqprod(bit, bit, bit)
    padded = [list(byte) for byte in byte_bits]
    padding = 136 - len(padded) % 136
    pad = bytearray(padding)
    pad[0] = 0x01
    pad[-1] |= 0x80
    padded.extend(constant_bytes(pad))
    state = [[0]*64 for _ in range(25)]
    for offset in range(0, len(padded), 136):
        bits = [bit for byte in padded[offset:offset+136] for bit in byte]
        for j, bit in enumerate(bits):
            state[j//64][j % 64] = _xor(c, state[j//64][j % 64], bit)
        state = _permutation(c, state)
    output = [bit for lane in state[:4] for bit in lane]
    return [output[i:i+8] for i in range(0, 256, 8)]


def keccak256_reference(data):
    """Integer-only Keccak reference for fixture generation and known vectors."""
    mask = (1 << 64)-1
    def rot(x, n):
        return ((x << n) | (x >> ((64-n) % 64))) & mask
    padded = bytearray(data)
    padding = 136-len(padded) % 136
    padded.extend(bytes(padding))
    padded[len(data)] = 1
    padded[-1] |= 128
    a = [0]*25
    for start in range(0, len(padded), 136):
        for i in range(17):
            a[i] ^= int.from_bytes(padded[start+i*8:start+(i+1)*8], 'little')
        for rc in _RC:
            parity = [a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20] for x in range(5)]
            delta = [parity[(x-1) % 5]^rot(parity[(x+1) % 5], 1) for x in range(5)]
            a = [v^delta[i % 5] for i, v in enumerate(a)]
            b = [0]*25
            for x in range(5):
                for y in range(5):
                    b[y+5*((2*x+3*y) % 5)] = rot(a[x+5*y], _ROT[x][y])
            a = [b[x+5*y]^((~b[(x+1) % 5+5*y]) & b[(x+2) % 5+5*y])
                 for y in range(5) for x in range(5)]
            a[0] ^= rc
    return b''.join(x.to_bytes(8, 'little') for x in a[:4])

