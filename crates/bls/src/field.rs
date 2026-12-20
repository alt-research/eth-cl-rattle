// What the three fields have in common, and what follows from that.

/// What has sums and products. Elements are always fully reduced, so equal ones have
/// equal limbs.
pub trait Ring: Copy + PartialEq {
    fn zero() -> Self;
    fn one() -> Self;
    fn add(&self, other: &Self) -> Self;
    fn sub(&self, other: &Self) -> Self;
    fn neg(&self) -> Self;
    fn mul(&self, other: &Self) -> Self;
    fn square(&self) -> Self;
    /// `self * a - b * c`, for less than the price of two products.
    fn mul_sub(&self, a: &Self, b: &Self, c: &Self) -> Self;

    fn is_zero(&self) -> bool {
        *self == Self::zero()
    }

    fn double(&self) -> Self {
        self.add(self)
    }

    /// `self` to the power of a little-endian number.
    ///
    /// Takes four bits at a time, so it needs 14 products first. Zeros at the
    /// top of the number cost nothing.
    fn pow(&self, exponent: &[u64]) -> Self {
        let mut table = [*self; 16];
        table[0] = Self::one();
        let mut i = 2;
        while i < 16 {
            table[i] = table[i - 1].mul(self);
            i += 1;
        }
        let mut result = Self::one();
        let mut started = false;
        let mut limb = exponent.len();
        while limb > 0 {
            limb -= 1;
            let mut left = 16u32;
            while left > 0 {
                left -= 1;
                if started {
                    result = result.square().square().square().square();
                }
                let digit = (exponent[limb] >> (4 * left) & 15) as usize;
                if digit != 0 {
                    result = result.mul(&table[digit]);
                    started = true;
                }
            }
        }
        result
    }
}

/// A field. The inverse is apart from the rest, since `pow` can give it.
pub trait Field: Ring {
    /// The inverse, or zero for zero.
    fn invert(&self) -> Self;
}

/// Inverts every element, at the price of one inversion and three products
/// for each. Zeros stay zero.
///
/// This is Montgomery's trick: `products` holds what comes before each
/// element, so the inverse of the whole product can be taken apart from the
/// back.
pub fn invert_all<F: Field>(elements: &mut [F]) {
    let mut products = Vec::with_capacity(elements.len());
    let mut product = F::one();
    let mut i = 0;
    while i < elements.len() {
        products.push(product);
        if !elements[i].is_zero() {
            product = product.mul(&elements[i]);
        }
        i += 1;
    }
    let mut inverse = product.invert();
    while i > 0 {
        i -= 1;
        if !elements[i].is_zero() {
            let own = inverse.mul(&products[i]);
            inverse = inverse.mul(&elements[i]);
            elements[i] = own;
        }
    }
}
