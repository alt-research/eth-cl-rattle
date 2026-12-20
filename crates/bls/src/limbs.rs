// Rows of a long multiplication, and reading and writing big-endian numbers.
//
// Each row takes two chains of carries: one for its own product, which can't
// overflow, and one that adds the product to the sum so far.

/// The low and the high half of `a * b`.
#[inline(always)]
pub fn wide(a: u64, b: u64) -> (u64, u64) {
    let product = (a as u128).wrapping_mul(b as u128);
    (product as u64, (product >> 64) as u64)
}

/// `t + a * w`: the lowest limb, and the six above it.
#[inline(always)]
pub fn add_row6(t: &[u64; 6], a: &[u64; 6], w: u64) -> (u64, [u64; 6]) {
    let (p0, h0) = wide(a[0], w);
    let (l1, h1) = wide(a[1], w);
    let (p1, c) = l1.carrying_add(h0, false);
    let (l2, h2) = wide(a[2], w);
    let (p2, c) = l2.carrying_add(h1, c);
    let (l3, h3) = wide(a[3], w);
    let (p3, c) = l3.carrying_add(h2, c);
    let (l4, h4) = wide(a[4], w);
    let (p4, c) = l4.carrying_add(h3, c);
    let (l5, h5) = wide(a[5], w);
    let (p5, c) = l5.carrying_add(h4, c);
    let p6 = h5.wrapping_add(c as u64);
    let (s0, c) = t[0].carrying_add(p0, false);
    let (s1, c) = t[1].carrying_add(p1, c);
    let (s2, c) = t[2].carrying_add(p2, c);
    let (s3, c) = t[3].carrying_add(p3, c);
    let (s4, c) = t[4].carrying_add(p4, c);
    let (s5, c) = t[5].carrying_add(p5, c);
    (s0, [s1, s2, s3, s4, s5, p6.wrapping_add(c as u64)])
}

/// `t + a * w`: the lowest limb, and the four above it.
#[inline(always)]
pub fn add_row4(t: &[u64; 4], a: &[u64; 4], w: u64) -> (u64, [u64; 4]) {
    let (p0, h0) = wide(a[0], w);
    let (l1, h1) = wide(a[1], w);
    let (p1, c) = l1.carrying_add(h0, false);
    let (l2, h2) = wide(a[2], w);
    let (p2, c) = l2.carrying_add(h1, c);
    let (l3, h3) = wide(a[3], w);
    let (p3, c) = l3.carrying_add(h2, c);
    let p4 = h3.wrapping_add(c as u64);
    let (s0, c) = t[0].carrying_add(p0, false);
    let (s1, c) = t[1].carrying_add(p1, c);
    let (s2, c) = t[2].carrying_add(p2, c);
    let (s3, c) = t[3].carrying_add(p3, c);
    (s0, [s1, s2, s3, p4.wrapping_add(c as u64)])
}

/// Whether `a` is at least `b`, for numbers of the same length.
pub fn is_at_least(a: &[u64], b: &[u64]) -> bool {
    if a.len() != b.len() {
        return a.len() > b.len();
    }
    let mut i = a.len();
    while i > 0 {
        i -= 1;
        if a[i] != b[i] {
            return a[i] > b[i];
        }
    }
    true
}

/// Where limb `i` of a big-endian number is, counted from the end.
fn limb_range(length: usize, i: usize) -> (usize, usize) {
    let end = length.saturating_sub(i.saturating_mul(8));
    (end.saturating_sub(8), end)
}

/// Reads limb `i`, counted from the end, of a big-endian number.
pub fn read_limb(bytes: &[u8], i: usize) -> u64 {
    let (start, end) = limb_range(bytes.len(), i);
    let mut limb = 0u64;
    if let Some(part) = bytes.get(start..end) {
        for byte in part {
            limb = limb << 8 | *byte as u64;
        }
    }
    limb
}

/// Writes limb `i`, counted from the end, of a big-endian number.
pub fn write_limb(bytes: &mut [u8], i: usize, limb: u64) {
    let (start, end) = limb_range(bytes.len(), i);
    let mut rest = limb;
    let mut at = end.min(bytes.len());
    while at > start {
        at -= 1;
        bytes[at] = rest as u8;
        rest >>= 8;
    }
}
