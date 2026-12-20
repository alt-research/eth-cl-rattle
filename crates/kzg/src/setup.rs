// The trusted setup of the mainnet ceremony: powers of a secret s, times the
// generators of both groups.

use crate::fft::{Roots, reverse_bits};
use crate::{Error, FIELD_ELEMENTS_PER_BLOB, FIELD_ELEMENTS_PER_CELL};
use bls::{Affine, Fp, Fp2, G1Affine, G2Affine, PreparedG2};

/// How many powers of s the setup has in G2.
const G2_LENGTH: usize = FIELD_ELEMENTS_PER_CELL + 1;

/// What every commitment and proof is made or checked with. Takes about
/// 1 MB, so keep just one.
pub struct Setup {
    /// `s^i` in G1.
    pub(crate) monomial: Vec<G1Affine>,
    /// The Lagrange polynomials at s in G1, in the order of a blob.
    pub(crate) lagrange: Vec<G1Affine>,
    /// Minus the generator of G2, s times the generator, and `s^64` times it.
    pub(crate) minus_one: PreparedG2,
    pub(crate) s: PreparedG2,
    pub(crate) s_to_cell: PreparedG2,
    /// The roots of unity for an extended blob.
    pub(crate) roots: Roots,
}

impl Setup {
    /// Reads the JSON file of the consensus specs,
    /// `presets/mainnet/trusted_setups/trusted_setup_4096.json`. There is a
    /// copy of it next to this crate's `src`.
    ///
    /// The points always have to be on their curves. Whether they are in the
    /// subgroups takes longer, so it is only checked if `is_strict` holds.
    /// Nothing checks that they are powers of one secret.
    pub fn from_json_text(text: &str, is_strict: bool) -> Result<Setup, Error> {
        let monomial = read_g1(text, "g1_monomial", is_strict)?;
        let natural = read_g1(text, "g1_lagrange", is_strict)?;
        let g2 = read_list::<96>(text, "g2_monomial", G2_LENGTH)?;
        let mut lagrange = Vec::with_capacity(natural.len());
        let bits = natural.len().trailing_zeros();
        let mut i = 0;
        while i < natural.len() {
            let Some(point) = natural.get(reverse_bits(i, bits)) else {
                return Err(Error::Setup);
            };
            lagrange.push(*point);
            i += 1;
        }
        let generator = Affine::<Fp2>::generator();
        let one = Affine::<Fp>::generator();
        let (Some(first), Some(s), Some(s_to_cell)) = (g2.first(), g2.get(1), g2.last()) else {
            return Err(Error::Setup);
        };
        if read_g2(first, is_strict)? != generator || monomial.first() != Some(&one) {
            return Err(Error::Setup);
        }
        Ok(Setup {
            monomial,
            lagrange,
            minus_one: PreparedG2::new(&generator.neg()),
            s: PreparedG2::new(&read_g2(s, is_strict)?),
            s_to_cell: PreparedG2::new(&read_g2(s_to_cell, is_strict)?),
            roots: Roots::new(13),
        })
    }
}

fn read_g1(text: &str, key: &str, is_strict: bool) -> Result<Vec<G1Affine>, Error> {
    let encoded = read_list::<48>(text, key, FIELD_ELEMENTS_PER_BLOB)?;
    let mut out = Vec::with_capacity(encoded.len());
    for bytes in &encoded {
        let point = if is_strict {
            Affine::<Fp>::from_bytes(bytes)
        } else {
            Affine::<Fp>::from_bytes_unchecked(bytes)
        };
        out.push(point.ok_or(Error::Point)?);
    }
    Ok(out)
}

fn read_g2(bytes: &[u8; 96], is_strict: bool) -> Result<G2Affine, Error> {
    let point = if is_strict {
        Affine::<Fp2>::from_bytes(bytes)
    } else {
        Affine::<Fp2>::from_bytes_unchecked(bytes)
    };
    point.ok_or(Error::Point)
}

/// Walks over JSON text.
struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    /// The next byte that isn't white space. Stays on it.
    fn peek(&mut self) -> u8 {
        while self.at < self.text.len() {
            let byte = self.text[self.at];
            if byte != b' ' && byte != b'\n' && byte != b'\r' && byte != b'\t' {
                return byte;
            }
            self.at += 1;
        }
        0
    }

    /// Steps over a byte.
    fn step(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    /// Steps over a byte that has to come next.
    fn take(&mut self, byte: u8) -> Result<(), Error> {
        if self.peek() == byte {
            self.step();
            Ok(())
        } else {
            Err(Error::Setup)
        }
    }

    /// Steps over the rest of a string, and gives it.
    fn string(&mut self) -> Result<&[u8], Error> {
        self.take(b'"')?;
        let start = self.at;
        while self.at < self.text.len() {
            let end = self.at;
            self.at += 1;
            if self.text[end] == b'"' {
                return self.text.get(start..end).ok_or(Error::Setup);
            }
        }
        Err(Error::Setup)
    }

    /// Steps over the rest of a list of strings.
    fn skip_list(&mut self) -> Result<(), Error> {
        // No string is shorter than a byte, so there can't be more of them.
        for _ in 0..self.text.len() {
            let next = self.peek();
            if next == b']' {
                self.step();
                return Ok(());
            }
            if next == b',' {
                self.step();
            }
            self.string()?;
        }
        Err(Error::Setup)
    }

    /// Goes to the start of the list that has this key.
    fn find(&mut self, key: &str) -> Result<(), Error> {
        self.take(b'{')?;
        for _ in 0..self.text.len() {
            let is_found = self.string()? == key.as_bytes();
            self.take(b':')?;
            self.take(b'[')?;
            if is_found {
                return Ok(());
            }
            self.skip_list()?;
            self.take(b',')?;
        }
        Err(Error::Setup)
    }
}

fn hex_digit(digit: u8) -> Result<u8, Error> {
    match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        b'A'..=b'F' => Ok(digit - b'A' + 10),
        _ => Err(Error::Setup),
    }
}

/// Reads `N` bytes from hexadecimal digits after `0x`.
fn read_hex<const N: usize>(text: &[u8]) -> Result<[u8; N], Error> {
    if text.len() < 2 || text[0] != b'0' || text[1] != b'x' {
        return Err(Error::Setup);
    }
    let digits = &text[2..];
    if digits.len() / 2 != N || digits.len() % 2 != 0 {
        return Err(Error::Setup);
    }
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = hex_digit(digits[2 * i])? << 4 | hex_digit(digits[2 * i + 1])?;
        i += 1;
    }
    Ok(out)
}

/// The list that an object has for a key, of exactly `count` strings. The
/// object may have nothing but such lists before it.
pub fn read_list<const N: usize>(
    text: &str,
    key: &str,
    count: usize,
) -> Result<Vec<[u8; N]>, Error> {
    let mut reader = Reader {
        text: text.as_bytes(),
        at: 0,
    };
    reader.find(key)?;
    let mut out = Vec::with_capacity(count);
    while out.len() < count {
        if !out.is_empty() {
            reader.take(b',')?;
        }
        out.push(read_hex::<N>(reader.string()?)?);
    }
    reader.take(b']')?;
    Ok(out)
}
