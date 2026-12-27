// How long things take, on one core.
//
//     cargo test --release -p kzg --test speed -- --ignored --nocapture

use kzg::{CellProver, Setup};
use std::hint::black_box;
use std::time::Instant;

/// Prints the shortest of some runs.
fn time<T>(name: &str, runs: usize, f: impl Fn() -> T) {
    let mut best = f64::MAX;
    for _ in 0..runs {
        let start = Instant::now();
        black_box(f());
        best = best.min(start.elapsed().as_secs_f64());
    }
    println!("{name}: {:.2} ms", best * 1e3);
}

fn make_blob(seed: u32) -> Vec<u8> {
    let mut blob = Vec::new();
    for i in 0..4096u32 {
        let mut element = hashes::sha256(&(seed << 16 | i).to_be_bytes());
        element[0] &= 0x3f;
        blob.extend_from_slice(&element);
    }
    blob
}

#[test]
#[ignore]
fn speed() {
    let text = include_str!("../trusted_setup_4096.json");
    time("read the setup, strict", 2, || {
        Setup::from_json_text(text, true)
    });
    time("read the setup", 2, || Setup::from_json_text(text, false));
    let setup = Setup::from_json_text(text, false).unwrap();
    time("prepare the cell prover", 1, || CellProver::new(&setup));
    let prover = CellProver::new(&setup);

    let blobs: Vec<Vec<u8>> = (0..6).map(make_blob).collect();
    let mut commitments = Vec::new();
    let mut blob_proofs = Vec::new();
    let (mut cells, mut proofs) = (Vec::new(), Vec::new());
    for blob in &blobs {
        let commitment = setup.blob_to_kzg_commitment(blob).unwrap();
        blob_proofs.push(setup.compute_blob_kzg_proof(blob, &commitment).unwrap());
        commitments.push(commitment);
        let (c, p) = prover.compute_cells_and_kzg_proofs(&setup, blob).unwrap();
        cells.push(c);
        proofs.push(p);
    }
    time("blob_to_kzg_commitment", 10, || {
        setup.blob_to_kzg_commitment(&blobs[0])
    });
    time("compute_blob_kzg_proof", 10, || {
        setup.compute_blob_kzg_proof(&blobs[0], &commitments[0])
    });
    time("verify_blob_kzg_proof", 10, || {
        setup.verify_blob_kzg_proof(&blobs[0], &commitments[0], &blob_proofs[0])
    });
    let slices: Vec<&[u8]> = blobs.iter().map(|b| &b[..]).collect();
    time("verify_blob_kzg_proof_batch, 6 blobs", 10, || {
        setup.verify_blob_kzg_proof_batch(&slices, &commitments, &blob_proofs)
    });
    time("compute_cells", 10, || setup.compute_cells(&blobs[0]));
    time("compute_cells_and_kzg_proofs", 5, || {
        prover.compute_cells_and_kzg_proofs(&setup, &blobs[0])
    });
    // One column of a block, a node's 8 columns, and a whole block.
    for columns in [1, 8, 128] {
        let (mut c, mut i, mut d, mut p) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for column in 0..columns {
            for blob in 0..blobs.len() {
                c.push(commitments[blob]);
                i.push(column as u64);
                d.push(&cells[blob][column][..]);
                p.push(proofs[blob][column]);
            }
        }
        assert_eq!(setup.verify_cell_kzg_proof_batch(&c, &i, &d, &p), Ok(true));
        time(
            &format!("verify_cell_kzg_proof_batch, 6 blobs, {columns} columns"),
            5,
            || setup.verify_cell_kzg_proof_batch(&c, &i, &d, &p),
        );
    }
    // Older columns of many blocks, as a node fetches them: 8 of each.
    let blobs: Vec<Vec<u8>> = (6..86).map(make_blob).collect();
    let mut of_blobs = Vec::new();
    for blob in &blobs {
        let commitment = setup.blob_to_kzg_commitment(blob).unwrap();
        let (cells, proofs) = prover.compute_cells_and_kzg_proofs(&setup, blob).unwrap();
        of_blobs.push((commitment, cells, proofs));
    }
    for blobs in [5, 10, 19, 20, 24, 32, 40, 64, 80] {
        let (mut c, mut i, mut d, mut p) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        for column in [3, 18, 33, 48, 63, 78, 93, 108] {
            for (commitment, cells, proofs) in &of_blobs[..blobs] {
                c.push(*commitment);
                i.push(column as u64);
                d.push(&cells[column][..]);
                p.push(proofs[column]);
            }
        }
        assert_eq!(setup.verify_cell_kzg_proof_batch(&c, &i, &d, &p), Ok(true));
        let count = p.len();
        time(
            &format!("verify_cell_kzg_proof_batch, {count} cells"),
            5,
            || setup.verify_cell_kzg_proof_batch(&c, &i, &d, &p),
        );
        time(&format!("read {count} proofs"), 5, || {
            bls::Affine::<bls::Fp>::from_bytes_all(&p)
        });
    }
    let indices: Vec<u64> = (64..128).collect();
    let half: Vec<&[u8]> = cells[0][64..].iter().map(|c| &c[..]).collect();
    time("recover_cells_and_kzg_proofs, 64 cells", 5, || {
        prover.recover_cells_and_kzg_proofs(&setup, &indices, &half)
    });
}
