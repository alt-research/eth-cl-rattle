// Numbers side by side, for the builds with proofs. `lanes.rs` stands in for it in builds by
// Cargo.

use std::simd::{ToBytes, simd_swizzle, u8x32};
pub use std::simd::{u32x8 as Lanes, u64x4 as LongLanes};

/// Whether four messages side by side take Keccak less time than one after the other.
pub const FOUR_ARE_FASTER: bool = true;

/// The bytes of each word in the opposite order.
fn swap(bytes: u8x32) -> u8x32 {
    simd_swizzle!(
        bytes,
        [
            3, 2, 1, 0, 7, 6, 5, 4, 11, 10, 9, 8, 15, 14, 13, 12, 19, 18, 17, 16, 23, 22, 21, 20,
            27, 26, 25, 24, 31, 30, 29, 28
        ]
    )
}

/// The eight words of a node, of which each has its highest byte first.
pub fn load(node: &[u8; 32]) -> Lanes {
    Lanes::from_le_bytes(swap(u8x32::from_array(*node)))
}

/// The node with these words.
pub fn store(words: Lanes) -> [u8; 32] {
    swap(words.to_le_bytes()).to_array()
}
