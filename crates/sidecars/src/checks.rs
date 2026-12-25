// The blobs that come beside blocks: whole ones until Electra (EIP-4844), and
// columns of cells from Fulu on (EIP-7594). Whether they belong to a block, and
// which columns a node keeps.

use hashes::{low_word, sha256};
use kzg::Setup;
use ssz::proof::is_valid_branch;
use types::network::{
    BlobSidecar, Cell, DataColumnSidecar, PartialDataColumnHeader, PartialDataColumnSidecar,
};
use types::{Pubkey, Root, Spec, Ssz};

/// Where the commitments are among the 16 places of a block's body.
const COMMITMENTS_PLACE: u64 = 11;
const BODY_DEPTH: usize = 4;

/// Whether the body of the sidecar's block has its commitment.
pub fn is_blob_included(s: &Spec, sidecar: &BlobSidecar) -> bool {
    let branch = &sidecar.kzg_commitment_inclusion_proof;
    let depth = branch.len().saturating_sub(BODY_DEPTH) as u32;
    if depth == 0 || sidecar.index >= s.max_blob_commitments_per_block {
        return false;
    }
    // Where the subtree of all commitments starts. No list is so long that the
    // shift goes too far.
    let Some(first) = COMMITMENTS_PLACE.checked_shl(depth) else {
        return false;
    };
    is_valid_branch(
        &sidecar.kzg_commitment.root(s),
        branch,
        branch.len(),
        first.saturating_add(sidecar.index),
        &sidecar.signed_block_header.message.body_root,
    )
}

/// Whether a sidecar's blob is what its commitment says.
pub fn is_blob_proved(setup: &Setup, sidecar: &BlobSidecar) -> bool {
    let (commitment, proof) = (&sidecar.kzg_commitment, &sidecar.kzg_proof);
    setup.verify_blob_kzg_proof(&sidecar.blob, commitment, proof) == Ok(true)
}

/// Whether these are the blobs of a block with these commitments.
pub fn are_blobs_proved(
    setup: &Setup,
    commitments: &[Pubkey],
    blobs: &[&[u8]],
    proofs: &[Pubkey],
) -> bool {
    setup.verify_blob_kzg_proof_batch(blobs, commitments, proofs) == Ok(true)
}

/// Whether a column has a cell and a proof for each blob of its block.
/// `commitments` are those of the sidecar until Fulu, and the block's from
/// Gloas on.
pub fn is_column_whole(s: &Spec, sidecar: &DataColumnSidecar, commitments: &[Pubkey]) -> bool {
    let count = sidecar.column.len();
    let has_too_many = !s.has(types::Fork::Gloas) && {
        let slot = sidecar.signed_block_header.message.slot;
        let epoch = slot.checked_div(s.slots_per_epoch).unwrap_or(0);
        count as u64 > s.blob_parameters(epoch).1
    };
    sidecar.index < s.number_of_columns
        && count > 0
        && !has_too_many
        && count == commitments.len()
        && count == sidecar.kzg_proofs.len()
}

/// Whether the body of the sidecar's block has its commitments, until Fulu.
pub fn is_column_included(s: &Spec, sidecar: &DataColumnSidecar) -> bool {
    is_valid_branch(
        &sidecar.kzg_commitments.root(s),
        &sidecar.kzg_commitments_inclusion_proof,
        BODY_DEPTH,
        COMMITMENTS_PLACE,
        &sidecar.signed_block_header.message.body_root,
    )
}

/// The same for what comes before the parts of a column.
pub fn is_header_included(s: &Spec, header: &PartialDataColumnHeader) -> bool {
    is_valid_branch(
        &header.kzg_commitments.root(s),
        &header.kzg_commitments_inclusion_proof,
        BODY_DEPTH,
        COMMITMENTS_PLACE,
        &header.signed_block_header.message.body_root,
    )
}

/// Whether the cells of a column are those that the commitments stand for.
pub fn is_column_proved(
    setup: &Setup,
    sidecar: &DataColumnSidecar,
    commitments: &[Pubkey],
) -> bool {
    are_cells_proved(
        setup,
        sidecar.index,
        commitments,
        &sidecar.column,
        &sidecar.kzg_proofs,
    )
}

/// The same for many columns of one block at once, which takes much less time than one after
/// another.
pub fn are_columns_proved(
    setup: &Setup,
    sidecars: &[DataColumnSidecar],
    block_commitments: &[Pubkey],
) -> bool {
    are_blocks_proved(setup, &[(block_commitments, sidecars)])
}

/// The same for columns of several blocks at once, each with its block's commitments. With 4
/// columns of each of 16 blocks, that takes half the time of one block after another.
pub fn are_blocks_proved(setup: &Setup, blocks: &[(&[Pubkey], &[DataColumnSidecar])]) -> bool {
    let mut commitments = Vec::new();
    let mut indices = Vec::new();
    let mut cells: Vec<&[u8]> = Vec::new();
    let mut proofs = Vec::new();
    for (block_commitments, sidecars) in blocks {
        for sidecar in sidecars.iter() {
            // Otherwise, the cells of one could be checked as if they were another's.
            if sidecar.column.len() != block_commitments.len()
                || sidecar.kzg_proofs.len() != block_commitments.len()
            {
                return false;
            }
            for commitment in block_commitments.iter() {
                commitments.push(*commitment);
            }
            for cell in sidecar.column.iter() {
                indices.push(sidecar.index);
                cells.push(cell);
            }
            for proof in sidecar.kzg_proofs.iter() {
                proofs.push(*proof);
            }
        }
    }
    setup.verify_cell_kzg_proof_batch(&commitments, &indices, &cells, &proofs) == Ok(true)
}

/// How many columns are checked together once one of all is wrong.
const GROUP: usize = 8;

/// Which of these columns of one block are what its commitments stand for. If all are, as
/// usual, that takes one check. If not, each group with a wrong one is looked through.
pub fn which_columns_are_proved(
    setup: &Setup,
    sidecars: &[DataColumnSidecar],
    commitments: &[Pubkey],
) -> Vec<bool> {
    let mut out = Vec::with_capacity(sidecars.len());
    if sidecars.len() > 1 && are_columns_proved(setup, sidecars, commitments) {
        out.resize(sidecars.len(), true);
        return out;
    }
    for group in sidecars.chunks(GROUP) {
        let are_proved = group.len() > 1
            && group.len() < sidecars.len()
            && are_columns_proved(setup, group, commitments);
        for sidecar in group {
            out.push(are_proved || is_column_proved(setup, sidecar, commitments));
        }
    }
    out
}

fn are_cells_proved(
    setup: &Setup,
    column: u64,
    commitments: &[Pubkey],
    column_cells: &[Cell],
    proofs: &[Pubkey],
) -> bool {
    let mut cells: Vec<&[u8]> = Vec::with_capacity(column_cells.len());
    for cell in column_cells.iter() {
        cells.push(cell);
    }
    let indices = vec![column; cells.len()];
    setup.verify_cell_kzg_proof_batch(commitments, &indices, &cells, proofs) == Ok(true)
}

/// Whether the cells of a part of a column are those that the block's
/// commitments stand for.
pub fn is_partial_column_proved(
    setup: &Setup,
    column: u64,
    sidecar: &PartialDataColumnSidecar,
    commitments: &[Pubkey],
) -> bool {
    let bits = &sidecar.cells_present_bitmap;
    let mut chosen = Vec::new();
    let mut i = 0;
    while i < commitments.len() {
        if bits.get(i) {
            chosen.push(commitments[i]);
        }
        i += 1;
    }
    are_cells_proved(
        setup,
        column,
        &chosen,
        &sidecar.partial_column,
        &sidecar.kzg_proofs,
    )
}

/// Whether these columns are what a block's blobs need to count as available.
/// An empty list is no reason to doubt it.
pub fn are_columns_available(
    s: &Spec,
    setup: &Setup,
    block: &Root,
    columns: &[DataColumnSidecar],
) -> bool {
    for sidecar in columns {
        let commitments = &sidecar.kzg_commitments;
        if sidecar.signed_block_header.message.root(s) != *block
            || !is_column_whole(s, sidecar, commitments)
            || !is_column_included(s, sidecar)
            || !is_column_proved(setup, sidecar, commitments)
        {
            return false;
        }
    }
    true
}

/// How many names to try for each group that a node keeps. A try finds a new one
/// with a chance of at least one in their number, so this is far more than anyone
/// needs.
const TRIES: u64 = 1 << 20;

/// The groups of columns that a node keeps, by its name on the network. `None`
/// if it can't keep so many.
pub fn custody_groups(s: &Spec, node: &Root, count: u64) -> Option<Vec<u64>> {
    let total = s.number_of_custody_groups;
    if count > total {
        return None;
    }
    if count == total {
        let mut groups = Vec::new();
        for group in 0..total {
            groups.push(group);
        }
        return Some(groups);
    }
    // The name is a big-endian number. It goes up by one until enough groups
    // are found.
    let mut number = *node;
    number.reverse();
    let mut groups: Vec<u64> = Vec::new();
    let mut tries = count.saturating_mul(TRIES);
    while (groups.len() as u64) < count {
        if tries == 0 {
            return None;
        }
        tries -= 1;
        let hash = sha256(&number);
        let group = low_word(&hash).checked_rem(total)?;
        if !groups.contains(&group) {
            groups.push(group);
        }
        let mut i = 0;
        while i < 32 {
            number[i] = number[i].wrapping_add(1);
            if number[i] != 0 {
                break;
            }
            i += 1;
        }
    }
    groups.sort();
    Some(groups)
}

/// The columns of a group.
pub fn columns_of_group(s: &Spec, group: u64) -> Option<Vec<u64>> {
    let total = s.number_of_custody_groups;
    if group >= total {
        return None;
    }
    let mut columns = Vec::new();
    for i in 0..s.number_of_columns / total {
        columns.push(total.checked_mul(i)?.checked_add(group)?);
    }
    Some(columns)
}
