// Changes to what a case's files hold, to look for input that stops a program.

/// Numbers that are likely to go wrong.
const EXTREMES: [u64; 12] = [
    0,
    1,
    2,
    31,
    32,
    255,
    1 << 31,
    1 << 32,
    1 << 63,
    (1 << 63) - 1,
    u64::MAX - 1,
    u64::MAX,
];

#[derive(Clone, Copy)]
pub struct Noise {
    pub seed: u64,
    /// Changes states too, although a node only takes those that it trusts.
    pub changes_states: bool,
}

/// SplitMix64.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// A number less than `limit`, which isn't zero.
    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }
}

fn is_state(name: &str) -> bool {
    matches!(
        name,
        "pre" | "post" | "state" | "anchor_state" | "anchor_block" | "initial_state" | "genesis"
    )
}

impl Noise {
    /// Maybe changes a file of a case. The same file always gets the same
    /// changes.
    pub fn alter(&self, case: &str, name: &str, bytes: &mut Vec<u8>) {
        if is_state(name) != self.changes_states || name == "post" {
            return;
        }
        let mut seed = self.seed;
        for byte in case.bytes().chain(name.bytes()) {
            seed = (seed ^ byte as u64).wrapping_mul(0x0100_0000_01b3);
        }
        let mut random = Random(seed);
        // In some rounds most files change, and in others only a few.
        let rarity = [1, 1, 2, 10][(self.seed % 4) as usize];
        if random.below(rarity) != 0 {
            return;
        }
        for _ in 0..1 + random.below(3) * random.below(2) {
            change(&mut random, bytes);
        }
    }
}

fn number_at(bytes: &[u8], at: usize, size: usize) -> u64 {
    let mut number = 0;
    for i in 0..size {
        number |= (bytes[at + i] as u64) << (8 * i);
    }
    number
}

fn change(random: &mut Random, bytes: &mut Vec<u8>) {
    let kind = random.below(16);
    if bytes.is_empty() || kind == 0 {
        for _ in 0..random.below(64) {
            bytes.push(random.next() as u8);
        }
        return;
    }
    if kind == 1 {
        bytes.truncate(random.below(bytes.len()));
        return;
    }
    if kind < 5 {
        let at = random.below(bytes.len());
        bytes[at] ^= 1 << random.below(8);
        return;
    }
    if kind < 7 {
        // Moves a piece to another place.
        let size = [4, 8, 32, 48, 96][random.below(5)];
        if bytes.len() > size {
            let from = random.below(bytes.len() - size);
            let to = random.below(bytes.len() - size);
            for i in 0..size {
                bytes[to + i] = bytes[from + i];
            }
        }
        return;
    }
    // Most are a number, or the place where a list starts.
    let size = if kind < 9 { 4 } else { 8 };
    if bytes.len() < size {
        return;
    }
    // The first fields are the most important ones.
    let reach = if random.below(2) == 0 {
        256
    } else {
        usize::MAX
    };
    let mut at = random.below((bytes.len() - size + 1).min(reach));
    // Most fields have such a place.
    if random.below(4) != 0 {
        at -= at % 4;
    }
    let old = number_at(bytes, at, size);
    let new = match random.below(6) {
        0 => old.wrapping_add(1 + random.next() % 8),
        1 => old.wrapping_sub(1 + random.next() % 8),
        2 => old.wrapping_add(random.next() % 64),
        3 => {
            let other = random.below(bytes.len() - size + 1);
            number_at(bytes, other, size)
        }
        _ => EXTREMES[random.below(EXTREMES.len())],
    };
    for i in 0..size {
        bytes[at + i] = (new >> (8 * i)) as u8;
    }
}
