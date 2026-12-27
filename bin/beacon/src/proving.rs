// The work with the blobs of one block that takes long, on several threads.

use crate::threads::both;
use kzg::Setup;
use produce::proved_cells;
use sidecars::{are_blocks_proved, which_columns_are_proved};
use types::network::DataColumnSidecar;
use types::{Pubkey, Root, Spec};

/// With fewer columns than this for a thread, checking them together saves too little.
const FEWEST_COLUMNS: usize = 8;

/// The same for columns of several blocks. They aren't urgent, and the more are checked
/// together, the less each takes: with 7 blobs in each block, 256 columns in two parts take about
/// 12 percent less than in four.
const FEWEST_OF_BLOCKS: usize = 128;

/// Columns of one block, and what they should stand for.
pub struct BlockColumns {
    pub root: Root,
    /// The rules of the block's fork.
    pub s: Spec,
    pub commitments: Vec<Pubkey>,
    pub sidecars: Vec<DataColumnSidecar>,
}

/// How many columns there are of these blocks.
pub fn count_columns(blocks: &[BlockColumns]) -> usize {
    let mut count = 0usize;
    for block in blocks {
        count = count.saturating_add(block.sidecars.len());
    }
    count
}

/// Which columns of each of these blocks are right, on up to `threads` threads. If all are, as
/// usual, they are checked together. If not, each block's are.
pub fn which_of_blocks_are_proved(
    setup: &Setup,
    blocks: &[BlockColumns],
    threads: usize,
) -> Vec<Vec<bool>> {
    let half = blocks.len() / 2;
    if threads >= 2
        && let (Some(left), Some(right)) = (blocks.get(..half), blocks.get(half..))
        && count_columns(left) >= FEWEST_OF_BLOCKS
        && count_columns(right) >= FEWEST_OF_BLOCKS
    {
        let (mut proved, mut more) = both(
            || which_of_blocks_are_proved(setup, left, threads / 2),
            || which_of_blocks_are_proved(setup, right, threads - threads / 2),
        );
        proved.append(&mut more);
        return proved;
    }
    let mut parts: Vec<(&[Pubkey], &[DataColumnSidecar])> = Vec::with_capacity(blocks.len());
    for block in blocks {
        parts.push((&block.commitments, &block.sidecars));
    }
    let are_proved = blocks.len() > 1 && are_blocks_proved(setup, &parts);
    let mut out = Vec::with_capacity(blocks.len());
    for block in blocks {
        out.push(if are_proved {
            vec![true; block.sidecars.len()]
        } else {
            which_are_proved(setup, &block.sidecars, &block.commitments, threads)
        });
    }
    out
}

/// Which of these columns of one block are what its commitments stand for, on up to `threads`
/// threads.
pub fn which_are_proved(
    setup: &Setup,
    sidecars: &[DataColumnSidecar],
    commitments: &[Pubkey],
    threads: usize,
) -> Vec<bool> {
    let half = sidecars.len() / 2;
    if threads >= 2
        && half >= FEWEST_COLUMNS
        && let (Some(left), Some(right)) = (sidecars.get(..half), sidecars.get(half..))
    {
        let (mut proved, more) = both(
            || which_are_proved(setup, left, commitments, threads / 2),
            || which_are_proved(setup, right, commitments, threads - threads / 2),
        );
        proved.extend_from_slice(&more);
        return proved;
    }
    which_columns_are_proved(setup, sidecars, commitments)
}

/// The cells of each blob, if the proofs of all of them are right, on up to `threads` threads.
/// `proofs` has those of the first blob's cells first.
pub fn proved_cells_of(
    setup: &Setup,
    commitments: &[Pubkey],
    proofs: &[Pubkey],
    blobs: &[Vec<u8>],
    threads: usize,
) -> Option<Vec<Vec<Vec<u8>>>> {
    let half = blobs.len() / 2;
    let cut = half.saturating_mul(proofs.len().checked_div(blobs.len()).unwrap_or(0));
    if threads >= 2
        && half >= 1
        && let (Some(left), Some(right)) = (blobs.get(..half), blobs.get(half..))
        && let (Some(of_left), Some(of_right)) = (commitments.get(..half), commitments.get(half..))
        && let (Some(before), Some(after)) = (proofs.get(..cut), proofs.get(cut..))
    {
        let (cells, more) = both(
            || proved_cells_of(setup, of_left, before, left, threads / 2),
            || proved_cells_of(setup, of_right, after, right, threads - threads / 2),
        );
        let mut cells = cells?;
        cells.append(&mut more?);
        return Some(cells);
    }
    proved_cells(setup, commitments, proofs, blobs)
}

/// The cells of each blob, on up to `threads` threads. `None` if one of them isn't a blob.
pub fn cells_of(setup: &Setup, blobs: &[Vec<u8>], threads: usize) -> Option<Vec<Vec<Vec<u8>>>> {
    let half = blobs.len() / 2;
    if threads >= 2
        && half >= 1
        && let (Some(left), Some(right)) = (blobs.get(..half), blobs.get(half..))
    {
        let (cells, more) = both(
            || cells_of(setup, left, threads / 2),
            || cells_of(setup, right, threads - threads / 2),
        );
        let mut cells = cells?;
        cells.append(&mut more?);
        return Some(cells);
    }
    let mut cells = Vec::with_capacity(blobs.len());
    for blob in blobs {
        cells.push(setup.compute_cells(blob).ok()?);
    }
    Some(cells)
}
