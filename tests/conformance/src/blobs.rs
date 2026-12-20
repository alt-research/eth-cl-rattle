// The vectors for blobs and their cells, of ethereum/cryptography-specs.

use crate::cases::number;
use crate::inputs::{all_bytes, answer, array, arrays, bytes, each, expect, same, slices};
use crate::resources::Resources;
use crate::tally::Tally;
use json::Json;
use kzg::{CellProver, Setup};

pub fn run(folder: &str, resources: &mut Resources, tally: &mut Tally) -> Result<(), String> {
    let (setup, prover) = resources.prover()?;
    each(folder, "kzg", tally, |handler, input, output| {
        case(setup, prover, handler, input, output)
    });
    Ok(())
}

fn case(
    setup: &Setup,
    prover: &CellProver,
    handler: &str,
    input: &Json,
    output: &Json,
) -> Option<Result<(), String>> {
    if handler.starts_with("verify_") {
        return Some(match is_valid(setup, handler, input, false) {
            Some(true) => {
                // Other data must not be valid too.
                let other = is_valid(setup, handler, input, true);
                answer(Some(true), output)
                    .and_then(|()| expect(other != Some(true), "other data is valid too"))
            }
            ours => answer(ours, output),
        });
    }
    Some(match handler {
        "compute_kzg_proof" => {
            let ours = proof_and_value(setup, input);
            match (ours, output.items()) {
                (None, _) => expect(output.is_null(), "refuses a valid input"),
                (Some((proof, y)), [theirs, value]) => {
                    same(Some(proof), theirs).and_then(|()| same(Some(y), value))
                }
                _ => Err("accepts an invalid input".to_string()),
            }
        }
        "compute_cells" => {
            let ours = input.get("blob").and_then(bytes);
            let ours = ours.and_then(|blob| setup.compute_cells(&blob).ok());
            same_list(ours, output)
        }
        "compute_cells_and_kzg_proofs" | "recover_cells_and_kzg_proofs" => {
            let ours = cells_and_proofs(setup, prover, handler, input);
            match (ours, output.items()) {
                (None, _) => expect(output.is_null(), "refuses a valid input"),
                (Some((cells, proofs)), [theirs, others]) => same_list(Some(cells), theirs)
                    .and_then(|()| expect(arrays(others) == Some(proofs), "other proofs")),
                _ => Err("accepts an invalid input".to_string()),
            }
        }
        "blob_to_kzg_commitment"
        | "compute_blob_kzg_proof"
        | "compute_challenge"
        | "compute_verify_cell_kzg_proof_batch_challenge" => {
            same(single(setup, handler, input), output)
        }
        _ => return None,
    })
}

fn same_list(ours: Option<Vec<Vec<u8>>>, output: &Json) -> Result<(), String> {
    let theirs = match output {
        Json::Null => None,
        _ => Some(all_bytes(output).ok_or("the output isn't a list of bytes")?),
    };
    expect(ours == theirs, "other cells")
}

fn numbers(value: &Json) -> Option<Vec<u64>> {
    let mut list = Vec::new();
    for item in value.items() {
        list.push(number(item).ok()?);
    }
    Some(list)
}

/// The functions with one result. Nothing if the input is refused.
fn single(setup: &Setup, handler: &str, input: &Json) -> Option<Vec<u8>> {
    if handler == "compute_verify_cell_kzg_proof_batch_challenge" {
        let mut cells = Vec::new();
        for elements in input.get("cosets_evals")?.items() {
            let mut cell = Vec::new();
            for element in all_bytes(elements)? {
                cell.extend_from_slice(&element);
            }
            cells.push(cell);
        }
        let challenge = kzg::compute_verify_cell_kzg_proof_batch_challenge(
            &arrays(input.get("commitments")?)?,
            &numbers(input.get("commitment_indices")?)?,
            &numbers(input.get("cell_indices")?)?,
            &slices(&cells),
            &arrays(input.get("proofs")?)?,
        );
        return Some(challenge.ok()?.to_vec());
    }
    let blob = bytes(input.get("blob")?)?;
    Some(match handler {
        "blob_to_kzg_commitment" => setup.blob_to_kzg_commitment(&blob).ok()?.to_vec(),
        "compute_challenge" => {
            let commitment = array(input.get("commitment")?)?;
            kzg::compute_challenge(&blob, &commitment).ok()?.to_vec()
        }
        _ => {
            let commitment = array(input.get("commitment")?)?;
            let proof = setup.compute_blob_kzg_proof(&blob, &commitment);
            proof.ok()?.to_vec()
        }
    })
}

fn proof_and_value(setup: &Setup, input: &Json) -> Option<(Vec<u8>, Vec<u8>)> {
    let blob = bytes(input.get("blob")?)?;
    let z = array(input.get("z")?)?;
    let (proof, y) = setup.compute_kzg_proof(&blob, &z).ok()?;
    Some((proof.to_vec(), y.to_vec()))
}

type CellsAndProofs = (Vec<Vec<u8>>, Vec<[u8; 48]>);

fn cells_and_proofs(
    setup: &Setup,
    prover: &CellProver,
    handler: &str,
    input: &Json,
) -> Option<CellsAndProofs> {
    if handler == "compute_cells_and_kzg_proofs" {
        let blob = bytes(input.get("blob")?)?;
        return prover.compute_cells_and_kzg_proofs(setup, &blob).ok();
    }
    let indices = numbers(input.get("cell_indices")?)?;
    let cells = all_bytes(input.get("cells")?)?;
    let all = prover.recover_cells_and_kzg_proofs(setup, &indices, &slices(&cells));
    all.ok()
}

/// Changes the last byte of a field element, which stays one.
fn change(list: &mut [Vec<u8>]) {
    if let Some(last) = list.last_mut()
        && last.len() >= 32
    {
        last[31] ^= 1;
    }
}

/// Nothing if the input is refused. An empty batch is valid, and has nothing to
/// change.
fn is_valid(setup: &Setup, handler: &str, input: &Json, changes: bool) -> Option<bool> {
    match handler {
        "verify_kzg_proof" => {
            let commitment = array(input.get("commitment")?)?;
            let z = array(input.get("z")?)?;
            let mut y: [u8; 32] = array(input.get("y")?)?;
            if changes {
                y[31] ^= 1;
            }
            let proof = array(input.get("proof")?)?;
            setup.verify_kzg_proof(&commitment, &z, &y, &proof).ok()
        }
        "verify_blob_kzg_proof" => {
            let mut blob = vec![bytes(input.get("blob")?)?];
            if changes {
                change(&mut blob);
            }
            let commitment = array(input.get("commitment")?)?;
            let proof = array(input.get("proof")?)?;
            let answer = setup.verify_blob_kzg_proof(&blob[0], &commitment, &proof);
            answer.ok()
        }
        "verify_blob_kzg_proof_batch" => {
            let mut blobs = all_bytes(input.get("blobs")?)?;
            if changes && blobs.is_empty() {
                return Some(false);
            }
            if changes {
                change(&mut blobs);
            }
            let commitments: Vec<[u8; 48]> = arrays(input.get("commitments")?)?;
            let proofs: Vec<[u8; 48]> = arrays(input.get("proofs")?)?;
            let answer = setup.verify_blob_kzg_proof_batch(&slices(&blobs), &commitments, &proofs);
            answer.ok()
        }
        _ => {
            let mut cells = all_bytes(input.get("cells")?)?;
            if changes && cells.is_empty() {
                return Some(false);
            }
            if changes {
                change(&mut cells);
            }
            let commitments: Vec<[u8; 48]> = arrays(input.get("commitments")?)?;
            let indices = numbers(input.get("cell_indices")?)?;
            let proofs: Vec<[u8; 48]> = arrays(input.get("proofs")?)?;
            let answer =
                setup.verify_cell_kzg_proof_batch(&commitments, &indices, &slices(&cells), &proofs);
            answer.ok()
        }
    }
}
