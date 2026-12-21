// The checksum of the framing format: CRC-32C, as in RFC 3720, and then masked.

/// The polynomial, with its lowest bit first.
const POLYNOMIAL: u32 = 0x82f6_3b78;

/// `TABLES[k][b]` is what the byte `b` does to the checksum when `k` more follow it.
static TABLES: [[u32; 256]; 8] = tables();

const fn tables() -> [[u32; 256]; 8] {
    let mut tables = [[0; 256]; 8];
    let mut byte = 0;
    while byte < 256 {
        let mut sum = byte as u32;
        let mut bit = 0u32;
        while bit < 8 {
            sum = if sum & 1 == 1 {
                sum >> 1 ^ POLYNOMIAL
            } else {
                sum >> 1
            };
            bit += 1;
        }
        tables[0][byte] = sum;
        byte += 1;
    }
    let mut k = 1;
    while k < 8 {
        let mut byte = 0;
        while byte < 256 {
            let before = tables[k - 1][byte];
            tables[k][byte] = before >> 8 ^ tables[0][before as u8 as usize];
            byte += 1;
        }
        k += 1;
    }
    tables
}

/// The CRC-32C of some bytes.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut sum = u32::MAX;
    let mut rest = bytes;
    while let Some((eight, after)) = rest.split_first_chunk::<8>() {
        let [a, b, c, d, e, f, g, h] = *eight;
        let [i, j, k, l] = sum.to_le_bytes();
        sum = TABLES[7][(a ^ i) as usize]
            ^ TABLES[6][(b ^ j) as usize]
            ^ TABLES[5][(c ^ k) as usize]
            ^ TABLES[4][(d ^ l) as usize]
            ^ TABLES[3][e as usize]
            ^ TABLES[2][f as usize]
            ^ TABLES[1][g as usize]
            ^ TABLES[0][h as usize];
        rest = after;
    }
    for &byte in rest {
        sum = sum >> 8 ^ TABLES[0][(sum as u8 ^ byte) as usize];
    }
    !sum
}

/// The checksum as frames hold it. A checksum over data that has one of its own could
/// come out wrong too often, and the mask prevents that.
pub fn masked_crc32c(bytes: &[u8]) -> u32 {
    crc32c(bytes).rotate_right(15).wrapping_add(0xa282_ead8)
}
