// Hashing to G2 as in RFC 9380, for the suite
// BLS12381G2_XMD:SHA-256_SSWU_RO_.

use crate::constants::{
    ISOGENY_KERNEL, ISOGENY_X, ISOGENY_Y, SWU_A, SWU_B, SWU_ROOT, SWU_Z, SWU_Z_A, SWU_Z_CUBED,
};
use crate::curve::Jacobian;
use crate::field::Ring;
use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::g2::{G2, G2Affine};
use hashes::Hasher;

/// How many bytes two elements of Fp2 need, and the hashes that gives.
const LENGTH: usize = 256;
const BLOCKS: usize = LENGTH / 32;

/// Stretches a message to `LENGTH` bytes (section 5.3.1). A tag of more than 255
/// bytes is replaced by a hash of it (section 5.3.3).
fn expand(message: &[u8], tag: &[u8]) -> [u8; LENGTH] {
    let hashed;
    let tag = if tag.len() > 255 {
        let mut hasher = Hasher::new();
        hasher.update(b"H2C-OVERSIZE-DST-");
        hasher.update(tag);
        hashed = hasher.finish();
        &hashed[..]
    } else {
        tag
    };
    let size = [tag.len() as u8];
    let mut hasher = Hasher::new();
    hasher.update(&[0; 64]);
    hasher.update(message);
    hasher.update(&[(LENGTH >> 8) as u8, LENGTH as u8, 0]);
    hasher.update(tag);
    hasher.update(&size);
    let first = hasher.finish();

    let mut out = [0u8; LENGTH];
    let mut block = [0u8; 32];
    let mut i = 0;
    while i < BLOCKS {
        let mut j = 0;
        while j < 32 {
            block[j] ^= first[j];
            j += 1;
        }
        hasher = Hasher::new();
        hasher.update(&block);
        hasher.update(&[i as u8 + 1]);
        hasher.update(tag);
        hasher.update(&size);
        block = hasher.finish();
        j = 0;
        while j < 32 {
            out[32 * i + j] = block[j];
            j += 1;
        }
        i += 1;
    }
    out
}

/// The simplified map of Shallue, van de Woestijne and Ulas (section 6.6.2),
/// to the curve `y^2 = x^3 + A x + B` that is 3-isogenous to the twist.
///
/// One power in Fp gives both a root and an inverse, and a second one
/// finishes the root in Fp2.
pub fn map_to_isogenous(u: &Fp2) -> (Fp2, Fp2) {
    let zu2 = SWU_Z.mul(&u.square());
    let tail = zu2.square().add(&zu2);
    // The first candidate for x, as a fraction.
    let (top, bottom) = if tail.is_zero() {
        (SWU_B, SWU_Z_A)
    } else {
        (SWU_B.mul(&tail.add(&Fp2::ONE)), SWU_A.neg().mul(&tail))
    };
    // The right side of the equation there is `w / bottom^4`.
    let bottom2 = bottom.square();
    let cube = top.square().add(&SWU_A.mul(&bottom2)).mul(&top);
    let w = cube.add(&SWU_B.mul(&bottom2).mul(&bottom)).mul(&bottom);

    // With n and d for the two norms, r is `1 / (d sqrt(n))` if n is a
    // square, and so is w then. Otherwise, the square of r is `-1 / (n d^2)`.
    let n = w.norm();
    let d = bottom.norm();
    let nd = n.mul(&d);
    let r = nd.mul(&d).inverse_root();
    let root = nd.mul(&r);
    let is_square = root.square() == n;
    let mut inverse = root.mul(&r);
    if !is_square {
        inverse = inverse.neg();
    }
    let inverse = bottom.conjugate().scale(&inverse);
    let mut x = top.mul(&inverse);
    let mut y;
    if is_square {
        y = w.root_by_norm(&root);
    } else {
        // The second candidate is `Z u^2` times the first, and the right side
        // there has the factor `Z^3 u^6`.
        x = x.mul(&zu2);
        let moved = w.mul(&SWU_Z_CUBED);
        y = moved.root_by_norm(&root.mul(&SWU_ROOT));
        y = y.mul(&u.square()).mul(u);
    }
    y = y.mul(&inverse.square());
    if y.is_odd() != u.is_odd() {
        y = y.neg();
    }
    (x, y)
}

/// `c[0] + c[1] x + c[2] x^2 + c[3] x^3`.
fn evaluate(c: &[Fp2; 4], x: &Fp2) -> Fp2 {
    c[3].mul(x).add(&c[2]).mul(x).add(&c[1]).mul(x).add(&c[0])
}

/// The isogeny to the twist (appendix E.3). Its denominators are the square
/// and the cube of `x - ISOGENY_KERNEL`, so that can be the z of the result.
fn isogeny(x: &Fp2, y: &Fp2) -> G2 {
    Jacobian {
        x: evaluate(&ISOGENY_X, x),
        y: evaluate(&ISOGENY_Y, x).mul(y),
        z: x.sub(&ISOGENY_KERNEL),
    }
}

/// Hashes a message to a point of G2. The tag keeps protocols apart.
pub fn hash_to_g2(message: &[u8], tag: &[u8]) -> G2 {
    let bytes = expand(message, tag);
    let mut sum = Jacobian::infinity();
    let mut i = 0;
    while i < 2 {
        let at = 128 * i;
        let u = Fp2 {
            c0: Fp::from_wide_bytes(&bytes[at..at + 64]),
            c1: Fp::from_wide_bytes(&bytes[at + 64..at + 128]),
        };
        let (x, y) = map_to_isogenous(&u);
        sum = sum.add(&isogeny(&x, &y));
        i += 1;
    }
    sum.clear_cofactor()
}

/// Like `hash_to_g2`, in affine coordinates.
pub fn hash_to_g2_affine(message: &[u8], tag: &[u8]) -> G2Affine {
    hash_to_g2(message, tag).to_affine()
}
