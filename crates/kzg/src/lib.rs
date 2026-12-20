// The polynomial commitments of EIP-4844 and EIP-7594, as specified in
// `specs/deneb/polynomial-commitments.md` and
// `specs/fulu/polynomial-commitments-sampling.md` of the consensus specs.
//
// Blobs and cells come as slices, and one of the wrong length is an error.
// So is every other input that the specs reject. A proof that is well formed
// but wrong gives `Ok(false)`.

mod blob;
mod cells;
mod fft;
mod proofs;
mod recovery;
mod setup;

pub use blob::compute_challenge;
pub use cells::compute_verify_cell_kzg_proof_batch_challenge;
pub use proofs::CellProver;
pub use setup::Setup;

pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;
pub const BYTES_PER_BLOB: usize = 32 * FIELD_ELEMENTS_PER_BLOB;
pub const FIELD_ELEMENTS_PER_CELL: usize = 64;
pub const BYTES_PER_CELL: usize = 32 * FIELD_ELEMENTS_PER_CELL;
/// How many cells a blob has once it is extended to twice its length.
pub const CELLS_PER_EXT_BLOB: usize = 128;

/// Why an input was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// A blob, a cell or a list has the wrong length.
    Length,
    /// A field element isn't below the modulus.
    FieldElement,
    /// A commitment or a proof isn't a point of the group.
    Point,
    /// A cell index is too large, repeated or out of order.
    Index,
    /// The text of the trusted setup can't be read.
    Setup,
}

#[cfg(test)]
mod tests;
