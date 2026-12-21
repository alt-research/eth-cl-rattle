// Where a key is in the tree of keys that come from one seed (EIP-2334).

/// The first level of every path: the number of the curve.
const PURPOSE: u32 = 12381;
/// The second level for Ethereum.
const COIN: u32 = 3600;
/// Four levels after `m` are the fewest: purpose, coin, account and use.
const FEWEST: usize = 4;

/// The levels after `m`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Path {
    pub levels: Vec<u32>,
}

impl Path {
    /// The path of the key that signs for validator `account` of a seed.
    pub fn signing(account: u32) -> Path {
        Path {
            levels: vec![PURPOSE, COIN, account, 0, 0],
        }
    }

    /// The path of the key to which its stake is paid out, if it isn't an address.
    pub fn withdrawal(account: u32) -> Path {
        Path {
            levels: vec![PURPOSE, COIN, account, 0],
        }
    }

    /// Reads a path such as `m/12381/3600/0/0/0`. There are no hardened levels,
    /// so nothing but digits is allowed.
    pub fn parse(text: &str) -> Option<Path> {
        let rest = match text.as_bytes() {
            [b'm', b'/', rest @ ..] => rest,
            _ => return None,
        };
        let mut levels = Vec::new();
        // The digits of a level so far, or `None` before the first of them.
        let mut level: Option<u32> = None;
        for byte in rest {
            if *byte == b'/' {
                levels.push(level?);
                level = None;
            } else {
                level = Some(with_digit(level.unwrap_or(0), *byte)?);
            }
        }
        levels.push(level?);
        if levels.len() < FEWEST || levels.first() != Some(&PURPOSE) {
            return None;
        }
        Some(Path { levels })
    }

    pub fn text(&self) -> String {
        let mut out = String::from("m");
        for level in &self.levels {
            out.push('/');
            out.push_str(&level.to_string());
        }
        out
    }
}

/// `10 * number` plus a digit, if it is one and the sum fits.
pub(crate) fn with_digit(number: u32, digit: u8) -> Option<u32> {
    if !digit.is_ascii_digit() {
        return None;
    }
    number.checked_mul(10)?.checked_add((digit - b'0') as u32)
}
