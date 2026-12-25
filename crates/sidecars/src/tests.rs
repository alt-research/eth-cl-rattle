// How many custody groups validators need, and which columns are proved.

use crate::{Custody, are_blocks_proved, validators_custody_requirement, which_columns_are_proved};
use kzg::{CellProver, Setup};
use types::network::DataColumnSidecar;
use types::{Fork, Seq, Spec, Ssz};

const ETH: u64 = 1_000_000_000;

#[test]
fn more_balance_needs_more_groups() {
    let s = Spec::mainnet(Fork::Fulu);
    // One validator, and up to eight with 32 ETH each, need the least.
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH]), 8);
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH; 8]), 8);
    // Then each 32 ETH more need one group more, and balances below don't count.
    assert_eq!(validators_custody_requirement(&s, &[32 * ETH; 9]), 9);
    assert_eq!(
        validators_custody_requirement(&s, &[2048 * ETH, 31 * ETH]),
        64
    );
    assert_eq!(
        validators_custody_requirement(&s, &[2048 * ETH, 33 * ETH]),
        65
    );
    // No node keeps more than all.
    assert_eq!(validators_custody_requirement(&s, &[2048 * ETH; 3]), 128);
    assert_eq!(validators_custody_requirement(&s, &[u64::MAX; 3]), 128);
    assert_eq!(validators_custody_requirement(&s, &[]), 8);
}

#[test]
fn the_number_of_groups_only_grows() {
    let s = Spec::mainnet(Fork::Fulu);
    let mut custody = Custody::new(4);
    // Without validators, nothing changes.
    assert_eq!(custody.update(&s, &[]), None);
    custody.attach(7, 10);
    custody.attach(8, 12);
    custody.attach(7, 11);
    assert_eq!(custody.validators(9), [7, 8]);
    assert_eq!(custody.update(&s, &[32 * ETH, 32 * ETH]), Some(8));
    assert_eq!(custody.update(&s, &[32 * ETH; 8]), None);
    assert_eq!(custody.update(&s, &[2048 * ETH; 2]), Some(128));
    // Once a validator is gone, its groups are still kept.
    assert_eq!(custody.validators(11), [8]);
    assert_eq!(custody.update(&s, &[32 * ETH]), None);
    assert_eq!(custody.groups(), 128);
    assert!(custody.validators(12).is_empty());
}

#[test]
fn wrong_columns_are_found_among_right_ones() {
    let s = Spec::minimal(Fork::Gloas);
    let text = include_str!("../../kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let prover = CellProver::new(&setup);
    let mut commitments = Vec::new();
    let mut blobs = Vec::new();
    for i in 0..2 {
        let mut blob = vec![0; 131_072];
        blob[1] = i;
        commitments.push(setup.blob_to_kzg_commitment(&blob).unwrap());
        blobs.push(prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap());
    }
    let column = |index: usize| {
        let mut sidecar = DataColumnSidecar::zero(&s);
        sidecar.index = index as u64;
        let cells = blobs
            .iter()
            .map(|(cells, _)| Seq::new(cells[index].clone()));
        sidecar.column = Seq::new(cells.collect());
        let proofs = blobs.iter().map(|(_, proofs)| proofs[index]);
        sidecar.kzg_proofs = Seq::new(proofs.collect());
        sidecar
    };
    let which =
        |sidecars: &[DataColumnSidecar]| which_columns_are_proved(&setup, sidecars, &commitments);
    for count in [0, 1, 2, 8, 9, 20] {
        let mut sidecars: Vec<DataColumnSidecar> = (0..count).map(|i| column(3 * i)).collect();
        assert_eq!(which(&sidecars), vec![true; count]);
        // The proofs of another column.
        for wrong in (0..count).step_by(7) {
            sidecars[wrong].kzg_proofs = column(3 * wrong + 1).kzg_proofs;
        }
        let expected: Vec<bool> = (0..count).map(|i| i % 7 != 0).collect();
        assert_eq!(which(&sidecars), expected);
    }
    // One with a cell too few and one with a cell too many, which together have as many as
    // two whole ones, don't pass.
    let mut sidecars = vec![column(0), column(1), column(2)];
    let mut cells = sidecars[0].column.to_vec();
    let mut proofs = sidecars[0].kzg_proofs.to_vec();
    let (cell, proof) = (cells.pop().unwrap(), proofs.pop().unwrap());
    sidecars[0].column = Seq::new(cells);
    sidecars[0].kzg_proofs = Seq::new(proofs);
    sidecars[1].column.push(cell);
    sidecars[1].kzg_proofs.push(proof);
    assert_eq!(which(&sidecars), [false, false, true]);
}

/// Columns of two blocks with their own blobs, checked at once.
#[test]
fn columns_of_several_blocks_at_once() {
    let s = Spec::minimal(Fork::Gloas);
    let text = include_str!("../../kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let prover = CellProver::new(&setup);
    let mut commitments = Vec::new();
    let mut blobs = Vec::new();
    for i in 1..4 {
        let mut blob = vec![0; 131_072];
        blob[1] = i;
        commitments.push(setup.blob_to_kzg_commitment(&blob).unwrap());
        blobs.push(prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap());
    }
    // A column with the cells of some of the blobs.
    let column = |index: usize, which: &[usize]| {
        let mut sidecar = DataColumnSidecar::zero(&s);
        sidecar.index = index as u64;
        for i in which {
            sidecar.column.push(Seq::new(blobs[*i].0[index].clone()));
            sidecar.kzg_proofs.push(blobs[*i].1[index]);
        }
        sidecar
    };
    let first = [column(5, &[0, 1]), column(90, &[0, 1])];
    let second = [column(5, &[2]), column(6, &[2]), column(127, &[2])];
    let (of_first, of_second) = (&commitments[..2], &commitments[2..]);
    assert!(are_blocks_proved(&setup, &[]));
    assert!(are_blocks_proved(
        &setup,
        &[(of_first, &first), (of_second, &second)]
    ));
    // Each with the other's commitments.
    assert!(!are_blocks_proved(
        &setup,
        &[(of_second, &first), (of_first, &second)]
    ));
    let mut wrong = second.clone();
    wrong[1].kzg_proofs = second[0].kzg_proofs.clone();
    assert!(!are_blocks_proved(
        &setup,
        &[(of_first, &first), (of_second, &wrong)]
    ));
    // A cell of the first block that came in the second one's column. In one list, all cells
    // would be right.
    let less = [column(5, &[0])];
    let more = [column(5, &[1, 2])];
    assert!(!are_blocks_proved(
        &setup,
        &[(of_first, &less), (of_second, &more)]
    ));
}
