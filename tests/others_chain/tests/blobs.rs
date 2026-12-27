// Blobs, their cells and the columns made of them, as other clients keep them ready so that
// their tests don't have to work them out.

use json::Json;
use kzg::{BYTES_PER_BLOB, BYTES_PER_CELL, CellProver, Setup};
use others_chain::*;
use sidecars::{are_columns_proved, is_column_proved, is_column_whole};
use std::path::{Path, PathBuf};
use types::builder::BlobsBundle;
use types::network::DataColumnSidecar;
use types::{Fork, Pubkey, Seq, Shape, Spec, Ssz};

types::shapes! {
    AllColumns(_s) = Shape::List(128);
}

/// The trusted setup. Its place can be given in `KZG_SETUP`, too.
fn setup() -> Setup {
    let ours = Path::new(env!("CARGO_MANIFEST_DIR"));
    let ours = ours.join("../../crates/kzg/trusted_setup_4096.json");
    let path = std::env::var_os("KZG_SETUP").map_or(ours, PathBuf::from);
    Setup::from_json_text(&text(&path), false).unwrap()
}

fn all_bytes(list: &Json) -> Vec<Vec<u8>> {
    list.items()
        .iter()
        .map(|item| item.bytes().unwrap())
        .collect()
}

/// Whether these are the cells of a blob, and if there are proofs, whether they are ours.
fn check_cells(
    setup: &Setup,
    prover: &CellProver,
    blob: &[u8],
    cells: &[Vec<u8>],
    proofs: Option<&[Vec<u8>]>,
) -> Outcome {
    same("the size of the blob", blob.len(), BYTES_PER_BLOB)?;
    let ours = prover.compute_cells_and_kzg_proofs(setup, blob);
    let (our_cells, our_proofs) = ours.map_err(|error| format!("{error:?}"))?;
    ensure(our_cells == cells, "our cells are others")?;
    let quick = setup
        .compute_cells(blob)
        .map_err(|error| format!("{error:?}"))?;
    ensure(quick == cells, "our cells without proofs are others")?;
    if let Some(proofs) = proofs {
        let ours: Vec<Vec<u8>> = our_proofs.iter().map(|proof| proof.to_vec()).collect();
        ensure(ours == proofs, "our proofs are others")?;
    }
    let commitment = setup
        .blob_to_kzg_commitment(blob)
        .map_err(|error| format!("{error:?}"))?;
    let indices: Vec<u64> = (0..cells.len() as u64).collect();
    let commitments = vec![commitment; cells.len()];
    let mut list: Vec<&[u8]> = cells.iter().map(|cell| &cell[..]).collect();
    let verify = |list: &[&[u8]]| {
        setup.verify_cell_kzg_proof_batch(&commitments, &indices, list, &our_proofs)
    };
    same("whether they are proved", verify(&list), Ok(true))?;
    // A blob can have the same cell everywhere, and then the order doesn't matter.
    let Some(other) = cells.iter().position(|cell| *cell != cells[0]) else {
        return Ok(());
    };
    list.swap(0, other);
    same(
        "whether they are proved in another order",
        verify(&list),
        Ok(false),
    )
}

#[test]
fn cells_of_lodestar_and_teku() {
    let (Some(lodestar), Some(teku)) = (client("lodestar"), client("teku")) else {
        return;
    };
    let setup = setup();
    let prover = CellProver::new(&setup);
    let mut report = Report::new("Lodestar, cells");
    for file in files(&lodestar.join("packages/beacon-node/test/fixtures/blobsAndCells")) {
        let case = yaml::parse(&bytes(&file)).unwrap();
        let blob = case
            .get("input")
            .and_then(|input| input.get("blob"))
            .unwrap();
        let [cells, proofs] = case.get("output").unwrap().items() else {
            panic!("another kind of output");
        };
        let outcome = check_cells(
            &setup,
            &prover,
            &blob.bytes().unwrap(),
            &all_bytes(cells),
            Some(&all_bytes(proofs)),
        );
        report.note(&name(&file), outcome);
    }
    report.end(6);

    let mut report = Report::new("Teku, cells");
    let folder = teku.join("storage/src/test/resources/tech/pegasys/teku/storage/client");
    let cases = json::parse(&bytes(&folder.join("valid_blobs_and_cells.json")));
    for (i, case) in cases.ok().unwrap().items().iter().enumerate() {
        let blob = case.get("blob").unwrap().bytes().unwrap();
        let cells = all_bytes(case.get("cells").unwrap());
        report.note(
            &i.to_string(),
            check_cells(&setup, &prover, &blob, &cells, None),
        );
    }
    report.end(2);
}

/// One blob of Lighthouse's tests, before and after Fulu, and its columns in Fulu and in
/// Gloas, where a column no longer has the commitments.
#[test]
fn columns_of_lighthouse() {
    let Some(lighthouse) = client("lighthouse") else {
        return;
    };
    let setup = setup();
    let prover = CellProver::new(&setup);
    let mut report = Report::new("Lighthouse, a blob and its columns");
    let node = lighthouse.join("beacon_node");
    let bundles = node.join("execution_layer/src/test_utils/fixtures/mainnet");
    let deneb: BlobsBundle = load(
        &Spec::mainnet(Fork::Deneb),
        &bundles.join("test_blobs_bundle.ssz"),
    );
    let s = Spec::mainnet(Fork::Fulu);
    let fulu: BlobsBundle = load(&s, &bundles.join("test_blobs_bundle_v2.ssz"));
    for (name, bundle) in [("Deneb", &deneb), ("Fulu", &fulu)] {
        let ours = setup.blob_to_kzg_commitment(&bundle.blobs[0]);
        report.note(
            name,
            same("the commitment", ours, Ok(bundle.commitments[0])),
        );
    }
    let is_proved =
        setup.verify_blob_kzg_proof(&deneb.blobs[0], &deneb.commitments[0], &deneb.proofs[0]);
    report.note(
        "the blob's proof",
        same("whether it is right", is_proved, Ok(true)),
    );
    let cells = bytes(&bundles.join("test_blobs_bundle_v2_cells.ssz"));
    let cells: Vec<Vec<u8>> = cells.chunks(BYTES_PER_CELL).map(<[u8]>::to_vec).collect();
    let proofs: Vec<Vec<u8>> = fulu.proofs.iter().map(|proof| proof.to_vec()).collect();
    let outcome = check_cells(&setup, &prover, &fulu.blobs[0], &cells, Some(&proofs));
    report.note("the cells", outcome);

    let commitments: Vec<Pubkey> = fulu.commitments.to_vec();
    let folder = node.join("beacon_chain/src/test_utils/fixtures");
    for (file, fork) in [
        ("test_data_column_sidecars.ssz", Fork::Fulu),
        ("test_data_column_sidecars_gloas.ssz", Fork::Gloas),
    ] {
        let s = Spec::mainnet(fork);
        let columns: Seq<DataColumnSidecar, AllColumns> = load(&s, &folder.join(file));
        report.note(file, same("the number of columns", columns.len(), 128));
        for (i, column) in columns.iter().enumerate() {
            let outcome = (|| {
                same("the index", column.index, i as u64)?;
                ensure(column.column[0].to_vec() == cells[i], "another cell")?;
                ensure(column.kzg_proofs[0].to_vec() == proofs[i], "another proof")?;
                ensure(is_column_whole(&s, column, &commitments), "it isn't whole")?;
                ensure(
                    is_column_proved(&setup, column, &commitments),
                    "it isn't proved",
                )?;
                let mut other = column.clone();
                other.index = (other.index + 1) % 128;
                let is_proved = is_column_proved(&setup, &other, &commitments);
                ensure(!is_proved, "it is proved for another place, too")
            })();
            report.note(&format!("{file}, column {i}"), outcome);
        }
        let all = are_columns_proved(&setup, &columns, &commitments);
        report.note(file, ensure(all, "together they aren't proved"));
    }
    report.end(264);
}

/// A column of a devnet with ten blobs. Learned from Teku's `MiscHelpersFuluTest`: the proofs
/// are right. That test also has a column without any blob, which must not be taken.
#[test]
fn column_of_teku() {
    let Some(teku) = client("teku") else { return };
    let folder = teku.join(
        "ethereum/spec/src/test/resources/tech/pegasys/teku/spec/logic/versions/fulu/helpers",
    );
    let setup = setup();
    let mut s = Spec::mainnet(Fork::Fulu);
    // So many blobs were allowed on that devnet.
    s.blob_schedule = vec![(0, 10)];
    let column: DataColumnSidecar = load(&s, &folder.join("sidecar.ssz"));
    let commitments: Vec<Pubkey> = column.kzg_commitments.to_vec();
    let mut report = Report::new("Teku, a column");
    let outcome = same("the number of blobs", commitments.len(), 10)
        .and_then(|()| ensure(is_column_whole(&s, &column, &commitments), "it isn't whole"))
        .and_then(|()| {
            ensure(
                is_column_proved(&setup, &column, &commitments),
                "it isn't proved",
            )
        });
    report.note("sidecar.ssz", outcome);
    let is_in = sidecars::is_column_included(&s, &column);
    println!("  its commitments are in its block: {is_in}");
    let empty = DataColumnSidecar::zero(&s);
    let is_whole = is_column_whole(&s, &empty, &[]);
    report.note(
        "no blobs",
        ensure(!is_whole, "a column without blobs is whole"),
    );
    report.end(2);
}
