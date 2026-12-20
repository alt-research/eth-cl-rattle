// All proofs of an extended blob's cells at once, by the method of Feist and
// Khovratovich, "Fast amortized KZG proofs".
//
// With l for the 64 values of a cell, the proof for a cell whose points all
// have the l-th power a is H(a), where the coefficients of H are points:
//
//     H_(j - 1) = sum over i of f_(i + l j) [s^i]
//
// Split by i modulo l, each part is a product of a Toeplitz matrix with
// points of the setup. Transforms of size 128 turn those matrices into
// diagonal ones, and what they do to the setup can be kept.

use crate::blob::read_blob;
use crate::cells::write_cells;
use crate::{CELLS_PER_EXT_BLOB, Error, FIELD_ELEMENTS_PER_CELL, Setup};
use bls::{Field, Fr, G1, G1Affine, Ring, halves, sums_of_multiples, to_affine_all, with_images};

/// How many rows of 64 coefficients a blob's polynomial has.
const ROWS: usize = CELLS_PER_EXT_BLOB / 2;

/// The transformed setup that makes proofs for cells. Takes 1.5 MB, and some
/// seconds to prepare. Checking proofs doesn't need it.
pub struct CellProver {
    /// For each root of unity of order 128 in bit-reversed order, the 64
    /// points that it has, each with its image under the endomorphism.
    points: Vec<G1Affine>,
}

impl CellProver {
    pub fn new(setup: &Setup) -> CellProver {
        let mut columns = Vec::with_capacity(FIELD_ELEMENTS_PER_CELL);
        let mut column = Vec::with_capacity(CELLS_PER_EXT_BLOB);
        let mut i = 0;
        while i < FIELD_ELEMENTS_PER_CELL {
            // Backwards, so that the product sums over indices that differ by
            // j, and not over those that add up to it.
            column.clear();
            column.resize(CELLS_PER_EXT_BLOB, G1::infinity());
            let mut row = 0;
            while row < ROWS {
                let to = (CELLS_PER_EXT_BLOB - row) % CELLS_PER_EXT_BLOB;
                let from = setup.monomial.get(FIELD_ELEMENTS_PER_CELL * row + i);
                if let (Some(to), Some(from)) = (column.get_mut(to), from) {
                    *to = from.to_jacobian();
                }
                row += 1;
            }
            setup.roots.evaluate(&mut column);
            columns.push(to_affine_all(&column));
            i += 1;
        }
        let mut points = Vec::with_capacity(FIELD_ELEMENTS_PER_CELL * CELLS_PER_EXT_BLOB);
        let mut root = 0;
        while root < CELLS_PER_EXT_BLOB {
            for column in &columns {
                if let Some(point) = column.get(root) {
                    points.push(*point);
                }
            }
            root += 1;
        }
        CellProver {
            points: with_images(&points),
        }
    }

    /// The proofs for all cells, given the polynomial's coefficients.
    fn prove(&self, setup: &Setup, coefficients: &[Fr]) -> Vec<[u8; 48]> {
        let mut scalars = vec![Fr::ZERO; FIELD_ELEMENTS_PER_CELL * CELLS_PER_EXT_BLOB];
        let scale = Fr::from_u64(CELLS_PER_EXT_BLOB as u64).invert();
        let mut column = Vec::with_capacity(CELLS_PER_EXT_BLOB);
        let mut i = 0;
        while i < FIELD_ELEMENTS_PER_CELL {
            column.clear();
            column.resize(CELLS_PER_EXT_BLOB, Fr::ZERO);
            let mut row = 0;
            while row < ROWS {
                let from = coefficients.get(FIELD_ELEMENTS_PER_CELL * row + i);
                if let (Some(to), Some(from)) = (column.get_mut(row), from) {
                    *to = from.mul(&scale);
                }
                row += 1;
            }
            setup.roots.evaluate(&mut column);
            let mut root = 0;
            while root < CELLS_PER_EXT_BLOB {
                let to = scalars.get_mut(FIELD_ELEMENTS_PER_CELL * root + i);
                if let (Some(to), Some(from)) = (to, column.get(root)) {
                    *to = *from;
                }
                root += 1;
            }
            i += 1;
        }
        let size = 2 * FIELD_ELEMENTS_PER_CELL;
        let mut products = sums_of_multiples(&self.points, &halves(&scalars), size);
        setup.roots.interpolate(&mut products);
        // Entry j is now H_(j - 1), for j from 1 to 63. The others aren't
        // part of H.
        let mut h = vec![G1::infinity(); CELLS_PER_EXT_BLOB];
        i = 1;
        while i < ROWS {
            if let (Some(to), Some(from)) = (h.get_mut(i - 1), products.get(i)) {
                *to = *from;
            }
            i += 1;
        }
        setup.roots.evaluate(&mut h);
        let proofs = to_affine_all(&h);
        let mut out = Vec::with_capacity(proofs.len());
        for proof in &proofs {
            out.push(proof.to_bytes());
        }
        out
    }

    /// The cells of a blob and their proofs.
    #[allow(clippy::type_complexity)]
    pub fn compute_cells_and_kzg_proofs(
        &self,
        setup: &Setup,
        blob: &[u8],
    ) -> Result<(Vec<Vec<u8>>, Vec<[u8; 48]>), Error> {
        let coefficients = setup.coefficients(read_blob(blob)?);
        Ok(self.cells_and_proofs(setup, &coefficients))
    }

    /// The same, from the polynomial's coefficients.
    pub(crate) fn cells_and_proofs(
        &self,
        setup: &Setup,
        coefficients: &[Fr],
    ) -> (Vec<Vec<u8>>, Vec<[u8; 48]>) {
        let mut values = coefficients.to_vec();
        setup.roots.evaluate(&mut values);
        let mut cells = write_cells(&values);
        cells.append(&mut write_cells(&setup.extend(coefficients)));
        (cells, self.prove(setup, coefficients))
    }
}
