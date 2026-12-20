// The official vectors, from the `kzg` folder of ethereum/cryptography-specs.
//
//     VECTORS=folder cargo test --release -p kzg --test vectors -- --nocapture

#[path = "../../bls/tests/vectors_common/mod.rs"]
mod vectors_common;

use kzg::{
    CellProver, Error, Setup, compute_challenge, compute_verify_cell_kzg_proof_batch_challenge,
};
use std::sync::LazyLock;
use vectors_common::{Value, each, each_altered};

const SETUP_TEXT: &str = include_str!("../trusted_setup_4096.json");

static SETUP: LazyLock<Setup> = LazyLock::new(|| Setup::from_json_text(SETUP_TEXT, true).unwrap());
static PROVER: LazyLock<CellProver> = LazyLock::new(|| CellProver::new(&SETUP));

fn folder(name: &str) -> String {
    format!("crypto/tests/kzg/{name}")
}

fn blobs(list: &Value) -> Vec<Vec<u8>> {
    list.list().iter().map(|item| item.bytes()).collect()
}

fn slices(list: &[Vec<u8>]) -> Vec<&[u8]> {
    list.iter().map(|item| &item[..]).collect()
}

fn numbers(list: &Value) -> Vec<u64> {
    list.list().iter().map(|item| item.number()).collect()
}

/// Whether some bytes are the expected ones, or were rightly refused.
fn is_expected<const N: usize>(result: Option<[u8; N]>, output: &Value) -> bool {
    match result {
        Some(bytes) => !output.is_null() && output.bytes() == bytes,
        None => output.is_null(),
    }
}

/// The same for an answer.
fn is_answer(result: Option<bool>, output: &Value) -> bool {
    match result {
        Some(answer) => !output.is_null() && output.truth() == answer,
        None => output.is_null(),
    }
}

type CellsAndProofs = (Vec<Vec<u8>>, Vec<[u8; 48]>);

fn are_cells_and_proofs(result: Option<CellsAndProofs>, output: &Value) -> bool {
    match result {
        Some((cells, proofs)) => {
            !output.is_null()
                && blobs(&output.list()[0]) == cells
                && output.list()[1].arrays().unwrap() == proofs
        }
        None => output.is_null(),
    }
}

#[test]
fn blob_to_kzg_commitment() {
    each(&folder("blob_to_kzg_commitment"), |input, output| {
        let blob = input.get("blob").bytes();
        is_expected(SETUP.blob_to_kzg_commitment(&blob).ok(), output)
    });
}

#[test]
fn challenge() {
    each(&folder("compute_challenge"), |input, output| {
        let commitment = input.get("commitment").array().unwrap();
        let blob = input.get("blob").bytes();
        is_expected(compute_challenge(&blob, &commitment).ok(), output)
    });
}

#[test]
fn compute_kzg_proof() {
    each(&folder("compute_kzg_proof"), |input, output| {
        let blob = input.get("blob").bytes();
        let z = input.get("z").array();
        match z.and_then(|z| SETUP.compute_kzg_proof(&blob, &z).ok()) {
            Some((proof, y)) => {
                !output.is_null()
                    && output.list()[0].bytes() == proof
                    && output.list()[1].bytes() == y
            }
            None => output.is_null(),
        }
    });
}

#[test]
fn compute_blob_kzg_proof() {
    each(&folder("compute_blob_kzg_proof"), |input, output| {
        let blob = input.get("blob").bytes();
        let commitment = input.get("commitment").array();
        let result = commitment.and_then(|c| SETUP.compute_blob_kzg_proof(&blob, &c).ok());
        is_expected(result, output)
    });
}

fn run_verify_kzg_proof(input: &Value, change: bool) -> Option<bool> {
    let mut y: [u8; 32] = input.get("y").array()?;
    if change {
        y[31] ^= 1;
    }
    let (commitment, proof) = (
        input.get("commitment").array()?,
        input.get("proof").array()?,
    );
    let z = input.get("z").array()?;
    SETUP.verify_kzg_proof(&commitment, &z, &y, &proof).ok()
}

#[test]
fn verify_kzg_proof() {
    each(&folder("verify_kzg_proof"), |input, output| {
        is_answer(run_verify_kzg_proof(input, false), output)
    });
    each_altered(&folder("verify_kzg_proof"), |input| {
        run_verify_kzg_proof(input, true) == Some(true)
    });
}

fn run_verify_blob(input: &Value, change: bool) -> Option<bool> {
    let mut blob = input.get("blob").bytes();
    if change {
        blob[31] ^= 1;
    }
    let (commitment, proof) = (
        input.get("commitment").array()?,
        input.get("proof").array()?,
    );
    SETUP.verify_blob_kzg_proof(&blob, &commitment, &proof).ok()
}

#[test]
fn verify_blob_kzg_proof() {
    each(&folder("verify_blob_kzg_proof"), |input, output| {
        is_answer(run_verify_blob(input, false), output)
    });
    each_altered(&folder("verify_blob_kzg_proof"), |input| {
        run_verify_blob(input, true) == Some(true)
    });
}

fn run_verify_blobs(input: &Value, change: bool) -> Option<bool> {
    let mut blobs = blobs(input.get("blobs"));
    // An empty batch is valid, and has nothing to alter.
    if change {
        if blobs.is_empty() {
            return Some(false);
        }
        let last = blobs.len() - 1;
        blobs[last][31] ^= 1;
    }
    let (commitments, proofs) = (
        input.get("commitments").arrays()?,
        input.get("proofs").arrays()?,
    );
    let result = SETUP.verify_blob_kzg_proof_batch(&slices(&blobs), &commitments, &proofs);
    result.ok()
}

#[test]
fn verify_blob_kzg_proof_batch() {
    each(&folder("verify_blob_kzg_proof_batch"), |input, output| {
        is_answer(run_verify_blobs(input, false), output)
    });
    each_altered(&folder("verify_blob_kzg_proof_batch"), |input| {
        run_verify_blobs(input, true) == Some(true)
    });
}

#[test]
fn compute_cells() {
    each(&folder("compute_cells"), |input, output| {
        match SETUP.compute_cells(&input.get("blob").bytes()) {
            Ok(cells) => !output.is_null() && blobs(output) == cells,
            Err(_) => output.is_null(),
        }
    });
}

#[test]
fn compute_cells_and_kzg_proofs() {
    each(&folder("compute_cells_and_kzg_proofs"), |input, output| {
        let blob = input.get("blob").bytes();
        let result = PROVER.compute_cells_and_kzg_proofs(&SETUP, &blob);
        are_cells_and_proofs(result.ok(), output)
    });
}

#[test]
fn cell_challenge() {
    let name = "compute_verify_cell_kzg_proof_batch_challenge";
    each(&folder(name), |input, output| {
        let mut cells = Vec::new();
        for elements in input.get("cosets_evals").list() {
            cells.push(blobs(elements).concat());
        }
        let result = compute_verify_cell_kzg_proof_batch_challenge(
            &input.get("commitments").arrays().unwrap(),
            &numbers(input.get("commitment_indices")),
            &numbers(input.get("cell_indices")),
            &slices(&cells),
            &input.get("proofs").arrays().unwrap(),
        );
        is_expected(result.ok(), output)
    });
}

fn run_verify_cells(input: &Value, change: bool) -> Option<bool> {
    let mut cells = blobs(input.get("cells"));
    if change {
        if cells.is_empty() {
            return Some(false);
        }
        let last = cells.len() - 1;
        cells[last][2047] ^= 1;
    }
    let (commitments, proofs) = (
        input.get("commitments").arrays()?,
        input.get("proofs").arrays()?,
    );
    let indices = numbers(input.get("cell_indices"));
    let cells = slices(&cells);
    SETUP
        .verify_cell_kzg_proof_batch(&commitments, &indices, &cells, &proofs)
        .ok()
}

#[test]
fn verify_cell_kzg_proof_batch() {
    each(&folder("verify_cell_kzg_proof_batch"), |input, output| {
        is_answer(run_verify_cells(input, false), output)
    });
    each_altered(&folder("verify_cell_kzg_proof_batch"), |input| {
        run_verify_cells(input, true) == Some(true)
    });
}

#[test]
fn recover_cells_and_kzg_proofs() {
    each(&folder("recover_cells_and_kzg_proofs"), |input, output| {
        let cells = blobs(input.get("cells"));
        let indices = numbers(input.get("cell_indices"));
        let result = PROVER.recover_cells_and_kzg_proofs(&SETUP, &indices, &slices(&cells));
        are_cells_and_proofs(result.ok(), output)
    });
}

#[test]
fn setups_that_are_wrong() {
    let read = |text: &str| Setup::from_json_text(text, true).err();
    assert_eq!(read(""), Some(Error::Setup));
    assert_eq!(
        read(&SETUP_TEXT[..SETUP_TEXT.len() / 2]),
        Some(Error::Setup)
    );
    // Another digit in the second point is hardly ever on the curve, and even
    // then not in the subgroup.
    let second = SETUP_TEXT.match_indices("0x").nth(1).unwrap().0 + 40;
    for digit in '0'..='9' {
        let mut text = SETUP_TEXT.to_string();
        text.replace_range(second..second + 1, &digit.to_string());
        assert_eq!(read(&text).is_none(), text == SETUP_TEXT);
    }
}

/// Blobs that aren't in the vectors, through every function.
#[test]
fn round_trip() {
    let blob = |seed: u8| {
        let mut blob = Vec::new();
        for i in 0..4096u32 {
            let mut input = vec![seed];
            input.extend_from_slice(&i.to_be_bytes());
            let mut element = hashes::sha256(&input);
            element[0] &= 0x3f;
            blob.extend_from_slice(&element);
        }
        blob
    };
    let all = [blob(1), blob(2), blob(3)];
    let (mut commitments, mut proofs) = (Vec::new(), Vec::new());
    for blob in &all {
        let commitment = SETUP.blob_to_kzg_commitment(blob).unwrap();
        proofs.push(SETUP.compute_blob_kzg_proof(blob, &commitment).unwrap());
        commitments.push(commitment);
    }
    let check = |proofs: &[[u8; 48]]| {
        SETUP.verify_blob_kzg_proof_batch(&slices(&all), &commitments, proofs)
    };
    assert_eq!(check(&proofs), Ok(true));
    proofs.swap(0, 2);
    assert_eq!(check(&proofs), Ok(false));
    assert_eq!(check(&proofs[1..]), Err(Error::Length));

    let (cells, proofs) = PROVER
        .compute_cells_and_kzg_proofs(&SETUP, &all[0])
        .unwrap();
    assert_eq!(SETUP.compute_cells(&all[0]).unwrap(), cells);
    // Every third cell, then enough others to make it 64.
    let mut indices: Vec<u64> = (0..128).filter(|i| i % 3 == 1).collect();
    indices.extend((0..128).filter(|i| i % 3 == 2).take(21));
    indices.sort();
    assert_eq!(indices.len(), 64);
    let some: Vec<&[u8]> = indices.iter().map(|&i| &cells[i as usize][..]).collect();
    let recovered = PROVER.recover_cells_and_kzg_proofs(&SETUP, &indices, &some);
    assert_eq!(recovered, Ok((cells.clone(), proofs.clone())));
    let few = PROVER.recover_cells_and_kzg_proofs(&SETUP, &indices[1..], &some[1..]);
    assert_eq!(few, Err(Error::Length));
    let first = vec![commitments[0]; 128];
    let mut order: Vec<u64> = (0..128).collect();
    let mut run = |swap: bool| {
        if swap {
            order.swap(3, 77);
        }
        SETUP.verify_cell_kzg_proof_batch(&first, &order, &slices(&cells), &proofs)
    };
    assert_eq!(run(false), Ok(true));
    assert_eq!(run(true), Ok(false));
}
