"""Writes src/constants.rs. Run `python3 tools/constants.py > src/constants.rs`
and then `cargo fmt`.

Everything follows from the curve's parameter, the generators and the numbers
of RFC 9380, sections 8.8.2 and E.3. The assertions check them against each
other.
"""

X = -0xD201000000010000
P = (X - 1) ** 2 * (X**4 - X**2 + 1) // 3 + X
ORDER = X**4 - X**2 + 1

G1 = (
    0x17F1D3A73197D7942695638C4FA9AC0FC3688C4F9774B905A14E3A3F171BAC586C55E83FF97A1AEFFB3AF00ADB22C6BB,
    0x08B3F481E3AAA0F1A09E30ED741D8AE4FCF5E095D5D00AF600DB18CB2C04B3EDD03CC744A2888AE40CAA232946C5E7E1,
)
G2 = (
    (
        0x024AA2B2F08F0A91260805272DC51051C6E47AD4FA403B02B4510B647AE3D1770BAC0326A805BBEFD48056C8C121BDB8,
        0x13E02B6052719F607DACD3A088274F65596BD0D09920B61AB5DA61BBDC7F5049334CF11213945D57E5AC7D055D042B7E,
    ),
    (
        0x0CE5D527727D6E118CC9CDC6DA2E351AADFD9BAA8CBDD3A76D429A695160D12C923AC9CC3BACA289E193548608B82801,
        0x0606C4A02EA734CC32ACD2B02BC28B99CB3E287E85A763AF267492AB572E99AB3F370D275CEC1DA1AAA9075FF05F79BE,
    ),
)

# The 3-isogeny of RFC 9380, section E.3, from the constant coefficient up.
A = 0x5C759507E8E333EBB5B7A9A47D7ED8532C52D39FD3A042A88B58423C50AE15D5C2638E343D9C71C6238AAAAAAAA97D6
B = 0x11560BF17BAA99BC32126FCED787C88F984F87ADF7AE0C7F9A208C6B4F20A4181472AAA9CB8D555526A9FFFFFFFFC71A
C = 0x8AB05F8BDD54CDE190937E76BC3E447CC27C3D6FBD7063FCD104635A790520C0A395554E5C6AAAA9354FFFFFFFFE38D
D = 0x171D6541FA38CCFAED6DEA691F5FB614CB14B4E7F4E810AA22D6108F142B85757098E38D0F671C7188E2AAAAAAAA5ED1
X_NUM = [(A, A), (0, B), (B + 4, C), (D, 0)]
E = 0x1530477C7AB4113B59A4C18B076D11930F7DA5D4A07F649BF54439D87D27E500FC8C25EBF8C92F6812CFC71C71C6D706
F = 0x5C759507E8E333EBB5B7A9A47D7ED8532C52D39FD3A042A88B58423C50AE15D5C2638E343D9C71C6238AAAAAAAA97BE
G = 0x11560BF17BAA99BC32126FCED787C88F984F87ADF7AE0C7F9A208C6B4F20A4181472AAA9CB8D555526A9FFFFFFFFC71C
H = 0x8AB05F8BDD54CDE190937E76BC3E447CC27C3D6FBD7063FCD104635A790520C0A395554E5C6AAAA9354FFFFFFFFE38F
I = 0x124C9AD43B6CF79BFBF7043DE3811AD0761B0F37A1E26286B0E977C69AA274524E79097A56DC4BD9E1B371C71C718B10
Y_NUM = [(E, E), (0, F), (G, H), (I, 0)]


def add(a, b):
    return ((a[0] + b[0]) % P, (a[1] + b[1]) % P)


def mul(a, b):
    return ((a[0] * b[0] - a[1] * b[1]) % P, (a[0] * b[1] + a[1] * b[0]) % P)


def power(a, n):
    out = (1, 0)
    while n:
        if n & 1:
            out = mul(out, a)
        a = mul(a, a)
        n >>= 1
    return out


def inverse(a):
    return power(a, P * P - 2)


def evaluate(coefficients, x):
    out = (0, 0)
    for c in reversed(coefficients):
        out = add(mul(out, x), c)
    return out


def limbs(value, count):
    return [(value >> (64 * i)) & (2**64 - 1) for i in range(count)]


def number(name, value, count, note):
    print(f"\n/// {note}")
    if count == 1:
        print(f"pub const {name}: u64 = {value:#x};")
    else:
        print(f"pub const {name}: [u64; {count}] = {array(value, count)};")


def array(value, count):
    return "[" + ", ".join(f"{limb:#018x}" for limb in limbs(value, count)) + "]"


def fp(name, value, note):
    print(f"\n/// {note}")
    print(f"pub const {name}: Fp = Fp({array(value * 2**384 % P, 6)});")


def pair(value):
    c0, c1 = (array(v * 2**384 % P, 6) for v in value)
    return f"Fp2 {{ c0: Fp({c0}), c1: Fp({c1}) }}"


def fp2(name, value, note):
    print(f"\n/// {note}")
    print(f"pub const {name}: Fp2 = {pair(value)};")


def fp2s(name, values, note):
    print(f"\n/// {note}")
    print(f"pub const {name}: [Fp2; {len(values)}] = [{', '.join(map(pair, values))}];")


print(
    """// The numbers behind BLS12-381 and its hash to G2. Written by
// tools/constants.py, which derives and checks them.
//
// Limbs come least significant first. Field elements are in Montgomery form.

use crate::fp::Fp;
use crate::fp2::Fp2;"""
)

number("P", P, 6, "The modulus of the base field.")
number("P_INVERSE", -pow(P, -1, 2**64) % 2**64, 1, "Minus the inverse of `P` modulo 2^64.")
number("P_RADIX", 2**384 % P, 6, "2^384 modulo `P`, which is one in Montgomery form.")
number("P_RADIX_SQUARED", 2**768 % P, 6, "2^768 modulo `P`.")
number("P_HALF", (P + 1) // 2, 6, "The least number that counts as large: `(P + 1) / 2`.")
number("P_MINUS_TWO", P - 2, 6, "The exponent that inverts.")
number("P_INVERT", 2 ** (3 * 384 + 25 * 33) % P, 6, "What `invert` has to multiply by at the end.")
number("P_ROOT", (P - 3) // 4, 6, "The exponent that gives `1 / sqrt(a)`, for a square `a`.")

number("ORDER", ORDER, 4, "The order of the groups, and the modulus of the scalar field.")
number("ORDER_INVERSE", -pow(ORDER, -1, 2**64) % 2**64, 1, "Minus the inverse of `ORDER` modulo 2^64.")
number("ORDER_RADIX", 2**256 % ORDER, 4, "2^256 modulo `ORDER`.")
number("ORDER_RADIX_SQUARED", 2**512 % ORDER, 4, "2^512 modulo `ORDER`.")
number("ORDER_MINUS_TWO", ORDER - 2, 4, "The exponent that inverts.")

print("\n/// Minus the curve's parameter x.")
print(f"pub const MINUS_X: u64 = {-X:#x};")
print("\n/// The square of x.")
print(f"pub const X_SQUARED: u128 = {X * X:#x};")
print("\n/// `2^255 / x^2`, rounded down.")
print(f"pub const X_SQUARED_RECIPROCAL: u128 = {2**255 // X**2:#x};")
assert 2**255 // X**2 < 2**128

fp("G1_X", G1[0], "The generator of G1.")
fp("G1_Y", G1[1], "See `G1_X`.")
fp2("G2_X", G2[0], "The generator of G2.")
fp2("G2_Y", G2[1], "See `G2_X`.")
assert pow(G1[1], 2, P) == (G1[0] ** 3 + 4) % P
assert mul(G2[1], G2[1]) == add(mul(mul(G2[0], G2[0]), G2[0]), (4, 4))


# The cube root of one for which (x, y) -> (beta x, y) multiplies G1 by -x^2.
def g1_add(a, b):
    if a is None or b is None:
        return a or b
    if a[0] == b[0]:
        if (a[1] + b[1]) % P == 0:
            return None
        slope = 3 * a[0] ** 2 * pow(2 * a[1], -1, P) % P
    else:
        slope = (b[1] - a[1]) * pow(b[0] - a[0], -1, P) % P
    x = (slope**2 - a[0] - b[0]) % P
    return (x, (slope * (a[0] - x) - a[1]) % P)


def g1_mul(a, n):
    out = None
    while n:
        if n & 1:
            out = g1_add(out, a)
        a = g1_add(a, a)
        n >>= 1
    return out


root = next(r for r in (pow(g, (P - 1) // 3, P) for g in range(2, 9)) if r != 1)
target = g1_mul(G1, ORDER - X * X % ORDER)
beta = next(b for b in (root, root**2 % P) if (b * G1[0] % P, G1[1]) == target)
fp("BETA", beta, "The cube root of one for which `(BETA x, y)` is `-x^2` times a point of G1.")

XI = (1, 1)
gamma = power(XI, (P - 1) // 6)
gammas = [power(gamma, i) for i in range(6)]
fp2s("FROBENIUS", gammas[1:], "`(1 + u)^(i (P - 1) / 6)`, for i from one to five.")
squares = [mul(g, (g[0], -g[1] % P)) for g in gammas]
assert all(s[1] == 0 for s in squares)
print("\n/// Each of those times its conjugate, for the square of the Frobenius map.")
print(f"pub const FROBENIUS_SQUARED: [Fp; 5] = [{', '.join(f'Fp({array(s[0] * 2**384 % P, 6)})' for s in squares[1:])}];")
fp2("PSI_X", inverse(gammas[2]), "What the endomorphism psi of G2 scales x by.")
fp2("PSI_Y", inverse(gammas[3]), "What psi scales y by.")
assert inverse(gammas[2])[0] == 0
psi2 = mul(inverse(gammas[2]), (0, -inverse(gammas[2])[1] % P))
assert psi2[1] == 0
fp("PSI_SQUARED_X", psi2[0], "What the square of psi scales x by. It negates y.")
assert mul(inverse(gammas[3]), (inverse(gammas[3])[0], -inverse(gammas[3])[1] % P)) == (P - 1, 0)

# The curve y^2 = x^3 + A x + B that the map to G2 starts from.
SWU_A, SWU_B, SWU_Z = (0, 240), (1012, 1012), (P - 2, P - 1)
fp2("SWU_A", SWU_A, "Coefficient A of the curve that is 3-isogenous to G2's.")
fp2("SWU_B", SWU_B, "Its coefficient B.")
fp2("SWU_Z", SWU_Z, "The Z of the map to it, which isn't a square.")
fp2("SWU_Z_CUBED", mul(mul(SWU_Z, SWU_Z), SWU_Z), "The cube of `SWU_Z`.")
fp2("SWU_Z_A", mul(SWU_Z, SWU_A), "`SWU_Z` times `SWU_A`.")
norm = (SWU_Z[0] ** 2 + SWU_Z[1] ** 2) ** 3 % P
root = pow(-norm, (P + 1) // 4, P)
assert root**2 % P == -norm % P
fp("SWU_ROOT", root, "A square root of minus the norm of `SWU_Z_CUBED`.")
fp2s("ISOGENY_X", X_NUM, "The numerator of the isogeny's x, from the constant coefficient up.")
fp2s("ISOGENY_Y", Y_NUM, "What the isogeny multiplies y by, likewise.")
kernel = (P - 6, 6)
fp2("ISOGENY_KERNEL", kernel, "The x where the isogeny has its pole.")
# A point of the first curve has to land on the second.
found = 0
for i in range(1, 20):
    x = (i, 3)
    right = add(add(mul(mul(x, x), x), mul(SWU_A, x)), SWU_B)
    if power(right, (P * P - 1) // 2) != (1, 0):
        continue
    z = add(x, (-kernel[0], -kernel[1]))
    z2 = mul(z, z)
    z6 = mul(mul(z2, z2), z2)
    new_x, factor = evaluate(X_NUM, x), evaluate(Y_NUM, x)
    left = mul(right, mul(factor, factor))
    assert left == add(mul(mul(new_x, new_x), new_x), mul((4, 4), z6))
    found += 1
assert found > 3
