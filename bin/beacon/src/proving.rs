// The work with the blobs of one block that takes long, on several threads.

use crate::threads::both;
use kzg::Setup;
use produce::proved_cells;
use sidecars::which_columns_are_proved;
use types::Pubkey;
use types::network::DataColumnSidecar;

/// With fewer columns than this for a thread, checking them together saves too little.
const FEWEST_COLUMNS: usize = 8;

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
