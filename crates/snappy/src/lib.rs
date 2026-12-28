// Snappy's raw format, in which gossip messages and the official vectors are
// compressed, after google/snappy's `format_description.txt`. And its framing format,
// for requests and their answers.

mod compress;
mod crc;
mod decompress;
mod frames;
mod search;

pub use compress::compress;
pub use crc::{crc32c, masked_crc32c};
pub use decompress::{SnappyError, decompress, decompressed_length};
pub use frames::{FrameError, STREAM_IDENTIFIER, Unframer, frame, max_compressed_len, unframe};
pub use search::compress_well;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn there_and_back() {
        let mut inputs: Vec<Vec<u8>> = vec![Vec::new(), vec![7], vec![0; 200_000]];
        let mut state = 1u64;
        for size in [3, 59, 60, 61, 62, 255, 256, 257, 258, 70_000] {
            let mut noise = Vec::new();
            let mut text = Vec::new();
            for i in 0..size {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                noise.push((state >> 56) as u8);
                text.push((i / 7 % 11) as u8 ^ (state >> 63) as u8);
            }
            inputs.push(noise);
            inputs.push(text);
        }
        // Repeats from near and far, of all sizes, and more in a row than a literal can have.
        let mut mixed = inputs[inputs.len() - 2].clone();
        mixed.extend_from_slice(&inputs[inputs.len() - 2]);
        for size in 1..300 {
            let from = size * 977 % (mixed.len() - size);
            let again = mixed[from..from + size].to_vec();
            mixed.extend_from_slice(&again);
            let near = mixed[mixed.len() - size - 1000..][..size].to_vec();
            mixed.extend_from_slice(&near);
            mixed.push(size as u8);
        }
        inputs.push(mixed);
        for input in &inputs {
            let packed = compress(input);
            assert!(decompress(&packed, input.len()).as_ref() == Ok(input));
            let smaller = compress_well(input);
            assert!(decompress(&smaller, input.len()).as_ref() == Ok(input));
            assert!(smaller.len() <= packed.len());
        }
        assert!(compress(&inputs[2]).len() < 10_000);
    }

    /// A copy's offset has two bytes.
    #[test]
    fn repeats_as_far_back_as_a_copy_reaches() {
        let mut state = 1u64;
        let mut noise = |size: usize| -> Vec<u8> {
            let next = |_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                (state >> 56) as u8
            };
            (0..size).map(next).collect()
        };
        let sizes = [65_534, 65_535, 65_536, 65_537].map(|offset| {
            let mut input = noise(offset);
            input.extend_from_within(..100);
            let packed = compress_well(&input);
            assert!(decompress(&packed, input.len()).as_ref() == Ok(&input));
            packed.len() < offset + 50
        });
        assert_eq!(sizes, [true, true, false, false]);
    }

    #[test]
    fn copies_that_overlap() {
        let packed = [7, 1 << 2, b'a', b'b', 1 | 1 << 2, 2];
        assert_eq!(decompress(&packed, 7), Ok(b"abababa".to_vec()));
    }

    #[test]
    fn what_cannot_be_decompressed() {
        use SnappyError::*;
        assert_eq!(decompress(&[], 9), Err(Truncated));
        assert_eq!(decompress(&[0xff; 6], 9), Err(BadLength));
        assert_eq!(
            decompress(&[0xff, 0xff, 0xff, 0xff, 0x7f], 9),
            Err(BadLength)
        );
        assert_eq!(decompress(&[10], 9), Err(TooLong));
        assert_eq!(decompress(&[1], 9), Err(WrongLength));
        assert_eq!(decompress(&[2, 1 << 2, 1], 9), Err(Truncated));
        assert_eq!(decompress(&[1, 1 << 2, 1, 2], 9), Err(WrongLength));
        assert_eq!(decompress(&[9, 0, 1, 2, 2, 0], 9), Err(BadOffset));
        assert_eq!(decompress(&[9, 0, 1, 2, 0, 0], 9), Err(BadOffset));
        assert_eq!(decompress(&[9, 252, 255, 255, 255, 255], 9), Err(Truncated));
    }

    /// A long message goes through the entries for the places before many times.
    #[test]
    fn a_longer_repeat_is_found_behind_a_newer_one() {
        let mut state = 1u64;
        for newer in [65_535, 65_536, 65_537, 196_606, 196_607, 196_608, 300_000] {
            let mut input = Vec::new();
            while input.len() < newer {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                input.push((state >> 56) as u8);
            }
            let older = newer - 5_000;
            input.extend_from_within(older..older + 8);
            input.extend_from_within(..50);
            let at = input.len();
            input.extend_from_within(older..older + 100);
            let mut places = search::Places::new();
            for place in 0..at {
                places.add(&input, place);
            }
            assert_eq!(places.longest(&input, at), (older, 100), "{newer}");
        }
    }
}
