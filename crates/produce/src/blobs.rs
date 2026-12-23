// What is sent with a signed block: its blobs one by one until Electra, and columns of
// cells from Fulu on.

use engine::BlobsBundle;
use kzg::Setup;
use ssz::merkle::{depth_for, number_chunk};
use ssz::proof::branch_of;
use types::network::{BlobSidecar, Cell, DataColumnSidecar};
use types::{
    BeaconBlockHeader, Fork, Pubkey, Root, Seq, SignedBeaconBlock, SignedBeaconBlockHeader, Spec,
    Ssz,
};

/// Where the commitments are among the 16 places of a block's body.
const COMMITMENTS_PLACE: usize = 11;

/// Whether the blobs of a payload belong to its commitments. The block is lost if they
/// don't. Looking takes time, and other clients trust their execution client, or only
/// look if they are asked to.
pub fn is_bundle_proved(s: &Spec, setup: &Setup, bundle: &BlobsBundle) -> bool {
    if !bundle.has_right_counts(s) {
        return false;
    }
    if !s.has(Fork::Fulu) {
        let mut blobs: Vec<&[u8]> = Vec::with_capacity(bundle.blobs.len());
        for blob in &bundle.blobs {
            blobs.push(blob);
        }
        let outcome =
            setup.verify_blob_kzg_proof_batch(&blobs, &bundle.commitments, &bundle.proofs);
        return outcome == Ok(true);
    }
    proved_cells(setup, &bundle.commitments, &bundle.proofs, &bundle.blobs).is_some()
}

/// The cells of each of these blobs, if the proofs of all cells are right, those of the first
/// blob first. As in Fulu and later.
pub fn proved_cells(
    setup: &Setup,
    of_blobs: &[Pubkey],
    proofs: &[Pubkey],
    blobs: &[Vec<u8>],
) -> Option<Vec<Vec<Vec<u8>>>> {
    if of_blobs.len() != blobs.len() {
        return None;
    }
    let mut cells = Vec::with_capacity(blobs.len());
    for blob in blobs {
        cells.push(setup.compute_cells(blob).ok()?);
    }
    let mut commitments = Vec::with_capacity(proofs.len());
    let mut indices = Vec::with_capacity(proofs.len());
    let mut all: Vec<&[u8]> = Vec::with_capacity(proofs.len());
    for (of_blob, commitment) in cells.iter().zip(of_blobs.iter()) {
        let mut index = 0u64;
        for cell in of_blob {
            commitments.push(*commitment);
            indices.push(index);
            all.push(cell);
            index = index.saturating_add(1);
        }
    }
    if setup.verify_cell_kzg_proof_batch(&commitments, &indices, &all, proofs) != Ok(true) {
        return None;
    }
    Some(cells)
}

/// The header of a signed block, for which the signature is good too.
pub fn signed_header(s: &Spec, signed: &SignedBeaconBlock) -> SignedBeaconBlockHeader {
    let block = &signed.message;
    SignedBeaconBlockHeader {
        message: BeaconBlockHeader {
            slot: block.slot,
            proposer_index: block.proposer_index,
            parent_root: block.parent_root,
            state_root: block.state_root,
            body_root: block.body.root(s),
        },
        signature: signed.signature,
        pq_signature: signed.pq_signature.clone(),
    }
}

/// The sidecars of a block in Deneb or Electra. `None` if the bundle isn't the block's,
/// or in another fork.
pub fn blob_sidecars(
    s: &Spec,
    signed: &SignedBeaconBlock,
    bundle: &BlobsBundle,
) -> Option<Vec<BlobSidecar>> {
    let commitments = &signed.message.body.blob_kzg_commitments;
    if !s.has(Fork::Deneb)
        || s.has(Fork::Fulu)
        || !bundle.has_right_counts(s)
        || bundle.commitments[..] != commitments[..]
    {
        return None;
    }
    let header = signed_header(s, signed);
    let mut leaves: Vec<Root> = Vec::with_capacity(commitments.len());
    for commitment in commitments.iter() {
        leaves.push(commitment.root(s));
    }
    let depth = depth_for(s.max_blob_commitments_per_block);
    let above = signed.message.body.leaves(s).branch(COMMITMENTS_PLACE);
    let mut sidecars = Vec::with_capacity(bundle.blobs.len());
    let parts = bundle.commitments.iter().zip(bundle.proofs.iter());
    for (blob, (commitment, proof)) in bundle.blobs.iter().zip(parts) {
        // From the commitment to the list, and with its length to the body.
        let place = sidecars.len();
        let mut branch = branch_of(&leaves, depth, place);
        branch.push(number_chunk(leaves.len() as u64));
        branch.extend_from_slice(&above);
        sidecars.push(BlobSidecar {
            index: place as u64,
            blob: Seq::new(blob.clone()),
            kzg_commitment: *commitment,
            kzg_proof: *proof,
            signed_block_header: header.clone(),
            kzg_commitment_inclusion_proof: Seq::new(branch),
        });
    }
    Some(sidecars)
}

/// The sidecars of a block in Fulu, one for each column, or none if it has no blobs.
/// `cells` has those of each blob, as `Setup::compute_cells` gives them. That takes the
/// most time here, and can be done for all blobs at once and before the block is signed.
/// `proofs` are those of the bundle. `None` if something isn't the block's, or in
/// another fork. From Gloas on, see `late_column_sidecars`.
pub fn column_sidecars(
    s: &Spec,
    signed: &SignedBeaconBlock,
    cells: &[Vec<Vec<u8>>],
    proofs: &[Pubkey],
) -> Option<Vec<DataColumnSidecar>> {
    let commitments = &signed.message.body.blob_kzg_commitments;
    let columns = s.number_of_columns as usize;
    if !s.has(Fork::Fulu)
        || s.has(Fork::Gloas)
        || cells.len() != commitments.len()
        || Some(proofs.len()) != cells.len().checked_mul(columns)
    {
        return None;
    }
    if cells.is_empty() {
        return Some(Vec::new());
    }
    let header = signed_header(s, signed);
    let branch = signed.message.body.leaves(s).branch(COMMITMENTS_PLACE);
    let mut sidecars = split(s, cells, proofs)?;
    for sidecar in &mut sidecars {
        sidecar.kzg_commitments = commitments.clone();
        sidecar.signed_block_header = header.clone();
        sidecar.kzg_commitments_inclusion_proof = Seq::new(branch.clone());
    }
    Some(sidecars)
}

/// The sidecars of a payload, which from Gloas on are sent with it and only name its block:
/// the commitments are in the bid there. `None` if the numbers of cells and proofs don't
/// fit, or in another fork.
pub fn late_column_sidecars(
    s: &Spec,
    slot: u64,
    block_root: &Root,
    cells: &[Vec<Vec<u8>>],
    proofs: &[Pubkey],
) -> Option<Vec<DataColumnSidecar>> {
    let columns = s.number_of_columns as usize;
    if !s.has(Fork::Gloas) || Some(proofs.len()) != cells.len().checked_mul(columns) {
        return None;
    }
    if cells.is_empty() {
        return Some(Vec::new());
    }
    let mut sidecars = split(s, cells, proofs)?;
    for sidecar in &mut sidecars {
        sidecar.slot = slot;
        sidecar.beacon_block_root = *block_root;
    }
    Some(sidecars)
}

/// The cells and proofs of each column, from those of each blob.
fn split(s: &Spec, cells: &[Vec<Vec<u8>>], proofs: &[Pubkey]) -> Option<Vec<DataColumnSidecar>> {
    let columns = s.number_of_columns as usize;
    let mut sidecars = Vec::with_capacity(columns);
    for index in 0..columns {
        let mut column: Vec<Cell> = Vec::with_capacity(cells.len());
        let mut column_proofs = Vec::with_capacity(cells.len());
        let mut start = 0usize;
        for of_blob in cells {
            column.push(Seq::new(of_blob.get(index)?.clone()));
            column_proofs.push(*proofs.get(start.checked_add(index)?)?);
            start = start.checked_add(columns)?;
        }
        let mut sidecar = DataColumnSidecar::zero(s);
        sidecar.index = index as u64;
        sidecar.column = Seq::new(column);
        sidecar.kzg_proofs = Seq::new(column_proofs);
        sidecars.push(sidecar);
    }
    Some(sidecars)
}
