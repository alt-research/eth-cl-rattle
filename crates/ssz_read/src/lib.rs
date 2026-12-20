// Cuts the encodings of SSZ into their parts. All input from the network goes
// through here, so nothing here may panic, whatever it is given. `total.rt` claims
// that, and `proofs` has the proof.

mod bits;
mod fault;
mod offsets;

pub use bits::{check_bit_vector, read_bit_list};
pub use fault::Fault;
pub use offsets::{OFFSET, Offsets, list_count, list_offsets, split_offset, vector_offsets};

#[cfg(test)]
mod tests {
    use super::*;

    fn table(offsets: &[u32], bodies: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for offset in offsets {
            bytes.extend_from_slice(&offset.to_le_bytes());
        }
        bytes.extend_from_slice(bodies);
        bytes
    }

    #[test]
    fn cuts_a_list_into_its_bodies() {
        let bytes = table(&[12, 14, 14], &[1, 2, 3]);
        let offsets = list_offsets(&bytes, Some(3)).unwrap();
        assert_eq!(offsets.count(), 3);
        assert_eq!(offsets.body(0), Ok(&[1, 2][..]));
        assert_eq!(offsets.body(1), Ok(&[][..]));
        assert_eq!(offsets.body(2), Ok(&[3][..]));
        assert_eq!(offsets.body(3), Err(Fault::OffsetPastScope));
        assert!(list_offsets(&bytes, Some(2)).is_err_and(|e| e == Fault::Limit));
    }

    #[test]
    fn refuses_bad_offsets() {
        let refuses = |bytes: &[u8], fault| {
            assert_eq!(list_offsets(bytes, None).err(), Some(fault));
        };
        refuses(&[4, 0, 0], Fault::ScopeTooSmall);
        refuses(&table(&[0], &[]), Fault::OffsetBelowTable);
        refuses(&table(&[6], &[0; 8]), Fault::OffsetUnaligned);
        refuses(&table(&[8], &[]), Fault::OffsetPastScope);
        refuses(&table(&[u32::MAX - 3], &[]), Fault::OffsetPastScope);
        refuses(&table(&[12, 14, 13], &[0; 3]), Fault::OffsetUnordered);
        refuses(&table(&[12, 14, 16], &[0; 3]), Fault::OffsetPastScope);
        let bytes = table(&[12, 12], &[0; 8]);
        assert_eq!(vector_offsets(&bytes, 2).err(), Some(Fault::FirstOffset));
        assert!(vector_offsets(&[], usize::MAX).is_err());
        assert_eq!(list_count(&[0; 6], 0, None), Err(Fault::ScopeUndivided));
        assert_eq!(list_count(&[0; 6], 4, None), Err(Fault::ScopeUndivided));
        assert_eq!(list_count(&[0; 6], 2, Some(3)), Ok(3));
    }

    #[test]
    fn reads_bit_lists() {
        assert_eq!(read_bit_list(&[1], None), Ok((vec![], 0)));
        assert_eq!(read_bit_list(&[0b1101], None), Ok((vec![0b101], 3)));
        assert_eq!(read_bit_list(&[7, 1], None), Ok((vec![7], 8)));
        assert_eq!(read_bit_list(&[7, 255], None), Ok((vec![7, 127], 15)));
        assert_eq!(read_bit_list(&[7, 1], Some(7)), Err(Fault::Limit));
        assert_eq!(read_bit_list(&[], None), Err(Fault::EmptyEncoding));
        assert_eq!(read_bit_list(&[0, 0], None), Err(Fault::NoDelimiter));
        assert_eq!(read_bit_list(&[1, 0], None), Err(Fault::TrailingZeros));
        assert_eq!(check_bit_vector(&[0xff, 1], 9), Ok(()));
        assert_eq!(check_bit_vector(&[0xff, 2], 9), Err(Fault::PaddingBits));
        assert_eq!(check_bit_vector(&[0xff], 9), Err(Fault::Scope));
        assert_eq!(check_bit_vector(&[], 0), Ok(()));
        assert_eq!(check_bit_vector(&[], u64::MAX), Err(Fault::Scope));
    }
}
