// Sums of many points, and of many multiples of points.
//
// Sums are taken in affine coordinates, where an addition costs six products
// once the inversions are shared. The multiples follow Pippenger's method.

use crate::curve::{Affine, Jacobian};
use crate::field::{Field, invert_all};
use crate::fr::Fr;
use crate::g1::{G1, G1Affine, split};

/// How many points to sort into buckets at once, so that they stay in the
/// processor's cache.
const SORTED: usize = 16384;

/// What an affine addition divides by. Zero if it needs no division.
fn divisor<F: Field>(p: &Affine<F>, q: &Affine<F>) -> F {
    if p.x != q.x {
        q.x.sub(&p.x)
    } else if p.y == q.y {
        p.y.double()
    } else {
        F::zero()
    }
}

/// Adds two points, given the inverse of `divisor`.
fn add_with<F: Field>(p: &Affine<F>, q: &Affine<F>, inverse: &F) -> Affine<F> {
    if p.is_infinity() {
        return *q;
    }
    if q.is_infinity() {
        return *p;
    }
    let top = if p.x != q.x {
        q.y.sub(&p.y)
    } else if p.y == q.y {
        let square = p.x.square();
        square.double().add(&square)
    } else {
        return Affine::infinity();
    };
    let slope = top.mul(inverse);
    let x = slope.square().sub(&p.x).sub(&q.x);
    Affine {
        x,
        y: slope.mul(&p.x.sub(&x)).sub(&p.y),
    }
}

/// Adds up each bucket's points. Bucket `i` has the `counts[i]` points from
/// `starts[i]` on, and its sum ends up in the first of them.
///
/// Every round adds the points of all buckets in pairs, after one inversion. So it
/// halves the counts, and there can't be more rounds than a count has bits.
pub(crate) fn add_up<F: Field>(points: &mut [Affine<F>], starts: &[usize], counts: &mut [usize]) {
    let mut divisors = Vec::with_capacity(points.len() / 2);
    let mut rounds = usize::BITS;
    while rounds > 0 {
        rounds -= 1;
        divisors.clear();
        let mut i = 0;
        while i < counts.len() && i < starts.len() {
            let mut at = starts[i];
            let end = at.saturating_add(counts[i]).min(points.len());
            while at < end && end - at > 1 {
                divisors.push(divisor(&points[at], &points[at + 1]));
                at += 2;
            }
            i += 1;
        }
        if divisors.is_empty() {
            return;
        }
        invert_all(&mut divisors);
        let mut inverses = divisors.iter();
        i = 0;
        while i < counts.len() && i < starts.len() {
            let start = starts[i];
            let end = start.saturating_add(counts[i]).min(points.len());
            let mut from = start;
            let mut to = start;
            while from < end && end - from > 1 {
                if let Some(inverse) = inverses.next() {
                    points[to] = add_with(&points[from], &points[from + 1], inverse);
                }
                from += 2;
                to += 1;
            }
            if from < end {
                points[to] = points[from];
                to += 1;
            }
            counts[i] = to - start;
            i += 1;
        }
    }
}

/// The sum of all points.
pub fn sum<F: Field>(points: &[Affine<F>]) -> Affine<F> {
    let mut points = points.to_vec();
    let mut counts = [points.len()];
    add_up(&mut points, &[0], &mut counts);
    match points.first() {
        Some(sum) => *sum,
        None => Affine::infinity(),
    }
}

/// How a scalar is cut into digits.
pub struct Windows {
    /// Bits in a digit, from 2 to 13.
    pub width: usize,
    pub count: usize,
}

impl Windows {
    /// Half of the base. That is also how many buckets a window has.
    #[inline(always)]
    fn half(&self) -> usize {
        1usize.wrapping_shl(self.width as u32) >> 1
    }
}

/// Picks the width that needs the fewest products. A point costs six in each
/// window, and each of its buckets about 14 at the end.
fn choose_windows(points: usize, bits: usize) -> Windows {
    let mut best = Windows { width: 2, count: 0 };
    let mut least = usize::MAX;
    let mut width = 2;
    while width <= 13 {
        // Two bits more, since digits have signs.
        let count = bits.saturating_add(2).div_ceil(width);
        let window = points.saturating_mul(6).saturating_add(7usize << width);
        let price = window.saturating_mul(count);
        if price < least {
            least = price;
            best = Windows { width, count };
        }
        width += 1;
    }
    best
}

/// A scalar with half of the base added to each digit, so that taking it off
/// again gives digits with signs.
pub fn shift_digits(scalar: u128, windows: &Windows) -> [u64; 3] {
    let mut limbs = [scalar as u64, (scalar >> 64) as u64, 0];
    let mut i = 0;
    while i < windows.count {
        i += 1;
        let at = windows.width.saturating_mul(i).saturating_sub(1);
        let mut limb = at / 64;
        let mut more = 1u64 << (at % 64);
        while limb < 3 && more != 0 {
            let (sum, carry) = limbs[limb].overflowing_add(more);
            limbs[limb] = sum;
            more = carry as u64;
            limb += 1;
        }
    }
    limbs
}

/// Digit `window` of what `shift_digits` gave: the bucket, counted from zero,
/// and whether the point is to be taken off. `None` for zero.
#[inline(always)]
pub fn digit(limbs: &[u64; 3], windows: &Windows, window: usize) -> Option<(usize, bool)> {
    let at = windows.width.wrapping_mul(window);
    let (limb, shift) = (at / 64, at % 64);
    if limb >= 3 {
        return None;
    }
    let mut bits = limbs[limb] >> shift;
    if limb < 2 {
        // This moves by 64 - shift bits.
        bits |= limbs[limb + 1] << 1 << (63 - shift);
    }
    let half = windows.half();
    let value = bits as usize & half.wrapping_mul(2).wrapping_sub(1);
    if value > half {
        Some((value - half - 1, false))
    } else if value < half {
        Some((half - value - 1, true))
    } else {
        None
    }
}

/// Sorts the points of some windows into buckets, adds each bucket up, and
/// writes the sums to `buckets`. `lanes` has the first point of each window,
/// and which one it is.
fn fill_buckets<F: Field>(
    points: &[Affine<F>],
    scalars: &[[u64; 3]],
    windows: &Windows,
    size: usize,
    lanes: &[(usize, usize)],
    buckets: &mut [Affine<F>],
) {
    let half = windows.half();
    let length = points.len().min(scalars.len());
    let mut counts = vec![0usize; buckets.len()];
    let mut first = 0usize;
    for (start, window) in lanes {
        let end = start.saturating_add(size).min(length);
        let mut i = *start;
        while i < end {
            if let Some((bucket, _)) = digit(&scalars[i], windows, *window) {
                if let Some(count) = counts.get_mut(first.saturating_add(bucket)) {
                    *count = count.saturating_add(1);
                }
            }
            i += 1;
        }
        first = first.saturating_add(half);
    }
    let mut starts = Vec::with_capacity(counts.len());
    let mut total = 0usize;
    for count in &counts {
        starts.push(total);
        total = total.saturating_add(*count);
    }
    let mut sorted = vec![Affine::infinity(); total];
    let mut next = starts.clone();
    first = 0;
    for (start, window) in lanes {
        let end = start.saturating_add(size).min(length);
        let mut i = *start;
        while i < end {
            if let Some((bucket, is_negative)) = digit(&scalars[i], windows, *window) {
                if let Some(at) = next.get_mut(first.saturating_add(bucket)) {
                    if let Some(place) = sorted.get_mut(*at) {
                        *place = if is_negative {
                            points[i].neg()
                        } else {
                            points[i]
                        };
                    }
                    *at = at.saturating_add(1);
                }
            }
            i += 1;
        }
        first = first.saturating_add(half);
    }
    add_up(&mut sorted, &starts, &mut counts);
    let mut b = 0;
    while b < counts.len() && b < starts.len() && b < buckets.len() {
        if counts[b] > 0 {
            if let Some(sum) = sorted.get(starts[b]) {
                buckets[b] = *sum;
            }
        }
        b += 1;
    }
}

/// `1 b[0] + 2 b[1] + 3 b[2] + ..`, for each lane of `half` buckets b.
///
/// From the last bucket down, `running` is their sum so far, and the result
/// the sum of all its values. All lanes go at once, to share inversions.
fn weigh<F: Field>(buckets: &[Affine<F>], half: usize) -> Vec<Affine<F>> {
    if half == 0 {
        return Vec::new();
    }
    let lanes = buckets.len() / half;
    let mut running = vec![Affine::infinity(); lanes];
    let mut totals = running.clone();
    let mut divisors = Vec::with_capacity(lanes.saturating_mul(2));
    let mut b = half;
    while b > 0 {
        b -= 1;
        // The totals are one step behind, so that both sums can be taken
        // together.
        divisors.clear();
        let mut lane = 0;
        let mut at = b;
        while lane < totals.len() && lane < running.len() && at < buckets.len() {
            divisors.push(divisor(&totals[lane], &running[lane]));
            divisors.push(divisor(&running[lane], &buckets[at]));
            at = at.saturating_add(half);
            lane += 1;
        }
        invert_all(&mut divisors);
        let mut inverses = divisors.iter();
        lane = 0;
        at = b;
        while lane < totals.len() && lane < running.len() && at < buckets.len() {
            if let Some(inverse) = inverses.next() {
                totals[lane] = add_with(&totals[lane], &running[lane], inverse);
            }
            if let Some(inverse) = inverses.next() {
                running[lane] = add_with(&running[lane], &buckets[at], inverse);
            }
            at = at.saturating_add(half);
            lane += 1;
        }
    }
    // The last step of the totals.
    divisors.clear();
    let mut lane = 0;
    while lane < totals.len() && lane < running.len() {
        divisors.push(divisor(&totals[lane], &running[lane]));
        lane += 1;
    }
    invert_all(&mut divisors);
    lane = 0;
    while lane < totals.len() && lane < running.len() && lane < divisors.len() {
        totals[lane] = add_with(&totals[lane], &running[lane], &divisors[lane]);
        lane += 1;
    }
    totals
}

/// Several sums of `scalars[i] * points[i]`, each over the next `size` pairs.
/// What is left at the end of either list, after a multiple of `size`, is
/// ignored.
///
/// This is Pippenger's method. Every digit of every sum has a lane of buckets,
/// and all that take the same steps share their inversions.
pub fn sums_of_multiples<F: Field>(
    points: &[Affine<F>],
    scalars: &[u128],
    size: usize,
) -> Vec<Jacobian<F>> {
    if size == 0 {
        return Vec::new();
    }
    let sums = points.len().min(scalars.len()) / size;
    let length = sums.saturating_mul(size);
    let mut all = 1u128;
    for scalar in scalars {
        all |= *scalar;
    }
    let windows = choose_windows(size, 128u32.saturating_sub(all.leading_zeros()) as usize);
    let mut shifted = Vec::with_capacity(scalars.len());
    for scalar in scalars {
        shifted.push(shift_digits(*scalar, &windows));
    }
    let mut lanes = Vec::with_capacity(sums.saturating_mul(windows.count));
    let mut start = 0usize;
    while start < length {
        let mut window = 0;
        while window < windows.count {
            lanes.push((start, window));
            window += 1;
        }
        start = start.saturating_add(size);
    }
    let half = windows.half();
    let mut buckets = vec![Affine::infinity(); half.saturating_mul(lanes.len())];
    let at_once = (SORTED / size).max(1);
    let mut rest = &mut buckets[..];
    for some in lanes.chunks(at_once) {
        let length = half.saturating_mul(some.len()).min(rest.len());
        let (own, others) = rest.split_at_mut(length);
        fill_buckets(points, &shifted, &windows, size, some, own);
        rest = others;
    }
    let totals = weigh(&buckets, half);
    let mut out = Vec::with_capacity(sums);
    for own in totals.chunks(windows.count.max(1)) {
        out.push(join_windows(own, &windows));
    }
    out
}

/// Adds the windows' sums up, each with its power of two.
fn join_windows<F: Field>(totals: &[Affine<F>], windows: &Windows) -> Jacobian<F> {
    let mut result = Jacobian::infinity();
    let mut window = totals.len();
    while window > 0 {
        window -= 1;
        let mut i = 0;
        while i < windows.width && !result.is_infinity() {
            result = result.double();
            i += 1;
        }
        result = result.add_affine(&totals[window]);
    }
    result
}

/// The sum of `scalars[i] * points[i]`. If one list is longer, its rest is
/// ignored.
pub fn sum_of_multiples<F: Field>(points: &[Affine<F>], scalars: &[u128]) -> Jacobian<F> {
    let size = points.len().min(scalars.len());
    match sums_of_multiples(points, scalars, size).first() {
        Some(sum) => *sum,
        None => Jacobian::infinity(),
    }
}

/// The sum of `scalars[i] * points[i]`, for points of G1. If one list is
/// longer, its rest is ignored.
///
/// The points have to be in the subgroup, since the endomorphism cuts the
/// scalars in half.
pub fn msm(points: &[G1Affine], scalars: &[Fr]) -> G1 {
    let length = points.len().min(scalars.len());
    sum_of_multiples(&with_images(&points[..length]), &halves(&scalars[..length]))
}

/// Each point, followed by the one that `halves` has the second half for.
pub fn with_images(points: &[G1Affine]) -> Vec<G1Affine> {
    let mut out = Vec::with_capacity(points.len().saturating_mul(2));
    for point in points {
        out.push(*point);
        out.push(point.endomorphism().neg());
    }
    out
}

/// Both halves of each scalar.
pub fn halves(scalars: &[Fr]) -> Vec<u128> {
    let mut out = Vec::with_capacity(scalars.len().saturating_mul(2));
    for scalar in scalars {
        let (low, high) = split(scalar);
        out.push(low);
        out.push(high);
    }
    out
}
