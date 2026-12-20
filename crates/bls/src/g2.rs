// The group G2, of points of the twist over Fp2.

use crate::constants::{G2_X, G2_Y, PSI_SQUARED_X, PSI_X, PSI_Y};
use crate::curve::{Affine, Jacobian};
use crate::field::Ring;
use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::g1::{read_flags, write_flags};

pub type G2Affine = Affine<Fp2>;
pub type G2 = Jacobian<Fp2>;

/// `4 a (1 + u)`, where `4 (1 + u)` is the b of the twist's equation.
pub fn mul_by_b(a: &Fp2) -> Fp2 {
    a.double().double().mul_by_xi()
}

impl Affine<Fp2> {
    pub fn generator() -> G2Affine {
        Affine { x: G2_X, y: G2_Y }
    }

    /// Decompresses a point of the twist, which may be infinity. It may also
    /// lie outside the subgroup, unlike with `from_bytes`.
    pub fn from_bytes_unchecked(bytes: &[u8; 96]) -> Option<G2Affine> {
        let (is_infinity, is_large) = read_flags(bytes[0])?;
        let mut c0 = [0u8; 48];
        let mut c1 = [0u8; 48];
        let mut i = 0;
        while i < 48 {
            c1[i] = bytes[i];
            c0[i] = bytes[48 + i];
            i += 1;
        }
        c1[0] &= 0x1f;
        let x = Fp2 {
            c0: Fp::from_bytes(&c0)?,
            c1: Fp::from_bytes(&c1)?,
        };
        if is_infinity {
            return if x.is_zero() {
                Some(Affine::infinity())
            } else {
                None
            };
        }
        let right = x.square().mul(&x).add(&mul_by_b(&Fp2::ONE));
        let mut y = right.sqrt()?;
        if y.is_large() != is_large {
            y = y.neg();
        }
        Some(Affine { x, y })
    }

    /// Decompresses a point of G2, which may be infinity.
    pub fn from_bytes(bytes: &[u8; 96]) -> Option<G2Affine> {
        let point = Affine::<Fp2>::from_bytes_unchecked(bytes)?;
        if point.is_in_subgroup() {
            Some(point)
        } else {
            None
        }
    }

    pub fn to_bytes(&self) -> [u8; 96] {
        let c0 = self.x.c0.to_bytes();
        let c1 = self.x.c1.to_bytes();
        let mut out = [0u8; 96];
        let mut i = 0;
        while i < 48 {
            out[i] = c1[i];
            out[48 + i] = c0[i];
            i += 1;
        }
        let is_infinity = self.is_infinity();
        out[0] |= write_flags(is_infinity, !is_infinity && self.y.is_large());
        out
    }

    /// The endomorphism psi: to the curve over the top field, the Frobenius
    /// map there, and back. On G2 it multiplies by the curve's parameter x.
    pub fn psi(&self) -> G2Affine {
        Affine {
            x: self.x.conjugate().mul(&PSI_X),
            y: self.y.conjugate().mul(&PSI_Y),
        }
    }

    /// The square of psi.
    pub fn psi_squared(&self) -> G2Affine {
        Affine {
            x: self.x.scale(&PSI_SQUARED_X),
            y: self.y.neg(),
        }
    }

    /// Whether a point of the twist is in G2, where psi acts as above and
    /// nowhere else. See Scott, "A note on group membership tests for G1, G2
    /// and GT on BLS pairing-friendly curves".
    pub fn is_in_subgroup(&self) -> bool {
        self.mul_by_minus_x().is_same(&self.psi().neg())
    }
}

impl Jacobian<Fp2> {
    pub fn psi(&self) -> G2 {
        Jacobian {
            x: self.x.conjugate().mul(&PSI_X),
            y: self.y.conjugate().mul(&PSI_Y),
            z: self.z.conjugate(),
        }
    }

    /// Multiplies any point of the twist into G2, by the effective cofactor
    /// of RFC 9380, section 8.8.2.
    ///
    /// By Budroni and Pintore, "Efficient hash maps to G2 on BLS curves",
    /// that is `x^2 - x - 1`, plus `x - 1` after psi, plus 2 after psi
    /// squared.
    pub fn clear_cofactor(&self) -> G2 {
        // With t for -x, the sum is t (t P - psi P) + t P - P - psi P, plus
        // the square of psi at 2 P.
        let minus_psi = self.psi().neg();
        let first = self.mul_by_minus_x().add(&minus_psi);
        let twice = self.double();
        let last = Jacobian {
            x: twice.x.scale(&PSI_SQUARED_X),
            y: twice.y.neg(),
            z: twice.z,
        };
        first
            .mul_by_minus_x()
            .add(&first)
            .add(&self.neg())
            .add(&last)
    }
}
