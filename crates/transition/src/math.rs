// Errors, and arithmetic that gives one instead of overflowing.

/// Why a block, or a part of one, is invalid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Invalid(pub &'static str);

impl Invalid {
    /// For a list of the state that is shorter than it has to be. `check_state` finds
    /// most of those.
    pub const SHORT: Invalid = Invalid("a state's list is too short");
}

pub type Outcome<T = ()> = Result<T, Invalid>;

pub fn ensure(holds: bool, reason: &'static str) -> Outcome {
    if holds { Ok(()) } else { Err(Invalid(reason)) }
}

const OVERFLOW: Invalid = Invalid("a number gets too large");

pub fn add(a: u64, b: u64) -> Outcome<u64> {
    match a.checked_add(b) {
        Some(sum) => Ok(sum),
        None => Err(OVERFLOW),
    }
}

pub fn subtract(a: u64, b: u64) -> Outcome<u64> {
    match a.checked_sub(b) {
        Some(difference) => Ok(difference),
        None => Err(Invalid("a number gets negative")),
    }
}

pub fn multiply(a: u64, b: u64) -> Outcome<u64> {
    match a.checked_mul(b) {
        Some(product) => Ok(product),
        None => Err(OVERFLOW),
    }
}

/// Rounds down. Zero if `b` is, which no network's settings have where this is used.
pub fn divide(a: u64, b: u64) -> u64 {
    a.checked_div(b).unwrap_or(0)
}

/// What `divide` leaves over, with the same exception.
pub fn remainder(a: u64, b: u64) -> u64 {
    a.checked_rem(b).unwrap_or(0)
}

/// An element of a list.
pub fn at<T>(items: &[T], i: usize) -> Outcome<&T> {
    match items.get(i) {
        Some(item) => Ok(item),
        None => Err(Invalid::SHORT),
    }
}

/// What is left of a list without its first elements.
pub fn rest<T: Clone>(items: Vec<T>, count: usize) -> Vec<T> {
    match items.get(count..) {
        Some(rest) => rest.to_vec(),
        None => Vec::new(),
    }
}

/// `a * b / c`, where only the result has to fit.
pub fn scale(a: u64, b: u64, c: u64) -> Outcome<u64> {
    // The product of two such numbers fits.
    match (a as u128).wrapping_mul(b as u128).checked_div(c as u128) {
        Some(scaled) if scaled <= u64::MAX as u128 => Ok(scaled as u64),
        Some(_) => Err(OVERFLOW),
        None => Err(Invalid("a number is divided by zero")),
    }
}

/// The largest number whose square isn't more than `n`.
pub fn square_root(n: u64) -> u64 {
    let mut root: u64 = 0;
    let mut bit: u64 = 1 << 31;
    while bit > 0 {
        let candidate = root | bit;
        // It has 32 bits at most, so its square fits.
        if candidate.wrapping_mul(candidate) <= n {
            root = candidate;
        }
        bit >>= 1;
    }
    root
}
