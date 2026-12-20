// Fourier transforms over roots of unity, for field elements and for points.
//
// Evaluations are kept in bit-reversed order, as blobs and cells have them.
// So one direction ends with that order and the other starts from it, and
// nothing ever has to be moved into place.

use bls::{Fr, G1, Ring};

/// The powers of a root of unity whose order is their number, a power of two.
pub struct Roots {
    powers: Vec<Fr>,
}

/// What a transform needs of its values.
pub trait Value: Copy {
    fn plus(&self, other: &Self) -> Self;
    fn minus(&self, other: &Self) -> Self;
    fn times(&self, scalar: &Fr) -> Self;
}

impl Value for Fr {
    fn plus(&self, other: &Fr) -> Fr {
        self.add(other)
    }

    fn minus(&self, other: &Fr) -> Fr {
        self.sub(other)
    }

    fn times(&self, scalar: &Fr) -> Fr {
        self.mul(scalar)
    }
}

impl Value for G1 {
    fn plus(&self, other: &G1) -> G1 {
        self.add(other)
    }

    fn minus(&self, other: &G1) -> G1 {
        self.add(&other.neg())
    }

    fn times(&self, scalar: &Fr) -> G1 {
        self.mul_fr(scalar)
    }
}

/// The lowest bits of `i`, in the opposite order.
pub fn reverse_bits(i: usize, bits: u32) -> usize {
    let others = usize::BITS.wrapping_sub(bits);
    i.reverse_bits().checked_shr(others).unwrap_or(0)
}

impl Roots {
    /// The roots of unity whose number is `2^log`, where `log` is at most 32.
    pub fn new(log: u32) -> Roots {
        let log = log.min(32);
        // Seven generates the group, so this power of it has that order.
        let exponent = Fr::ONE.neg().number();
        let mut shifted = [0u64; 4];
        let mut i = 0;
        while i < 4 {
            let above = if i < 3 { exponent[i + 1] } else { 0 };
            // The shift goes by 32 first, so that none of them is by 64.
            let joined = (above as u128) << 64 | exponent[i] as u128;
            shifted[i] = (joined >> log) as u64;
            i += 1;
        }
        let root = Fr::from_u64(7).pow(&shifted);
        let count = 1usize << log;
        let mut powers = Vec::with_capacity(count);
        let mut power = Fr::ONE;
        for _ in 0..count {
            powers.push(power);
            power = power.mul(&root);
        }
        Roots { powers }
    }

    /// How many there are.
    pub fn count(&self) -> usize {
        self.powers.len()
    }

    /// A power of the root, for any exponent.
    pub fn power(&self, exponent: usize) -> Fr {
        self.at(exponent.checked_rem(self.powers.len()).unwrap_or(0))
    }

    /// The same for exponents below their number.
    fn at(&self, exponent: usize) -> Fr {
        match self.powers.get(exponent) {
            Some(power) => *power,
            None => Fr::ONE,
        }
    }

    /// Evaluates a polynomial at as many roots of unity as it has
    /// coefficients, a power of two that divides the number of roots here.
    /// The results are in bit-reversed order.
    pub fn evaluate<T: Value>(&self, values: &mut [T]) {
        let mut half = values.len() / 2;
        while half > 0 {
            let size = half.saturating_mul(2);
            let step = self.powers.len() / size;
            for part in values.chunks_mut(size) {
                let (low, high) = part.split_at_mut(half.min(part.len()));
                let mut k = 0usize;
                while k < low.len() && k < high.len() {
                    let (a, b) = (low[k], high[k]);
                    low[k] = a.plus(&b);
                    let difference = a.minus(&b);
                    high[k] = if k == 0 {
                        difference
                    } else {
                        difference.times(&self.at(k.wrapping_mul(step)))
                    };
                    k += 1;
                }
            }
            half /= 2;
        }
    }

    /// The opposite of `evaluate`, but for a factor of their number in each
    /// coefficient.
    pub fn interpolate<T: Value>(&self, values: &mut [T]) {
        let count = self.powers.len();
        let length = values.len();
        let mut half = 1usize;
        while half < length {
            let size = half.saturating_mul(2);
            let step = count / size;
            for part in values.chunks_mut(size) {
                let (low, high) = part.split_at_mut(half.min(part.len()));
                let mut k = 0usize;
                while k < low.len() && k < high.len() {
                    let a = low[k];
                    let mut b = high[k];
                    if k > 0 {
                        b = b.times(&self.at(count.wrapping_sub(k.wrapping_mul(step))));
                    }
                    low[k] = a.plus(&b);
                    high[k] = a.minus(&b);
                    k += 1;
                }
            }
            half = size;
        }
    }
}

/// Multiplies element `i` by `first * ratio^i`.
pub fn scale_by_powers(values: &mut [Fr], first: &Fr, ratio: &Fr) {
    let mut factor = *first;
    let mut i = 0;
    while i < values.len() {
        values[i] = values[i].mul(&factor);
        factor = factor.mul(ratio);
        i += 1;
    }
}
