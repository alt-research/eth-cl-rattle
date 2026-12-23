// Blobs that a validator client hands in are proved on several threads, with the same outcome as
// on one.

use crate::proving::{cells_of, proved_cells_of};
use kzg::{CellProver, Setup};

#[test]
fn blobs_are_proved_the_same_on_any_number_of_threads() {
    let text = include_str!("../../../../crates/kzg/trusted_setup_4096.json");
    let setup = Setup::from_json_text(text, true).unwrap();
    let prover = CellProver::new(&setup);
    let mut blobs = Vec::new();
    let mut commitments = Vec::new();
    let mut proofs = Vec::new();
    for number in 0..5 {
        let mut blob = vec![number; 131_072];
        for i in (0..blob.len()).step_by(32) {
            blob[i] = 0;
        }
        commitments.push(setup.blob_to_kzg_commitment(&blob).unwrap());
        let (_, of_blob) = prover.compute_cells_and_kzg_proofs(&setup, &blob).unwrap();
        proofs.extend(of_blob);
        blobs.push(blob);
    }
    let cells = cells_of(&setup, &blobs, 1).unwrap();
    for threads in [1, 2, 3, 8] {
        let prove = |commitments: &[_], proofs: &[_], blobs: &[_]| {
            proved_cells_of(&setup, commitments, proofs, blobs, threads)
        };
        assert!(prove(&commitments, &proofs, &blobs).as_ref() == Some(&cells));
        assert!(prove(&[], &[], &[]) == Some(Vec::new()));

        // One wrong proof of any blob is enough.
        for place in [0, 255, 256, 511, 639] {
            let mut wrong = proofs.clone();
            wrong[place] = commitments[1];
            assert!(prove(&commitments, &wrong, &blobs).is_none());
        }
        let mut wrong = commitments.clone();
        wrong.swap(1, 4);
        assert!(prove(&wrong, &proofs, &blobs).is_none());
        let mut wrong = blobs.clone();
        wrong[2][0] = 0xff;
        assert!(prove(&commitments, &proofs, &wrong).is_none());

        // So is one that is missing or left over.
        let mut more = proofs.clone();
        more.push(proofs[0]);
        assert!(prove(&commitments, &proofs[..639], &blobs).is_none());
        assert!(prove(&commitments, &more, &blobs).is_none());
        assert!(prove(&commitments[..4], &proofs, &blobs).is_none());
        assert!(prove(&commitments, &proofs, &blobs[..4]).is_none());
    }
}
