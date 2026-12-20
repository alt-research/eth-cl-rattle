// The cells of an extended blob, and checking their proofs (EIP-7594).

use crate::blob::{read_blob, read_elements, read_point};
use crate::fft::{reverse_bits, scale_by_powers};
use crate::{
    BYTES_PER_CELL, CELLS_PER_EXT_BLOB, Error, FIELD_ELEMENTS_PER_BLOB, FIELD_ELEMENTS_PER_CELL,
    Setup,
};
use bls::{Field, Fr, G1Affine, Ring, msm, pairing_check};
use hashes::Hasher;

const BATCH_DOMAIN: &[u8] = b"RCKZGCBATCH__V1_";

/// The exponent of the root of unity that a cell's points start from. All of
/// them are that root times a root of order 64.
pub fn cell_exponent(cell: usize) -> usize {
    reverse_bits(cell, 7)
}

/// The challenge that `verify_cell_kzg_proof_batch` combines its equations
/// with, as a big-endian number. `commitment_indices` says which of the
/// commitments each cell belongs to.
pub fn compute_verify_cell_kzg_proof_batch_challenge(
    commitments: &[[u8; 48]],
    commitment_indices: &[u64],
    cell_indices: &[u64],
    cells: &[&[u8]],
    proofs: &[[u8; 48]],
) -> Result<[u8; 32], Error> {
    let count = cells.len();
    if commitment_indices.len() != count || cell_indices.len() != count || proofs.len() != count {
        return Err(Error::Length);
    }
    let mut hasher = Hasher::new();
    hasher.update(BATCH_DOMAIN);
    hasher.update(&(FIELD_ELEMENTS_PER_BLOB as u64).to_be_bytes());
    hasher.update(&(FIELD_ELEMENTS_PER_CELL as u64).to_be_bytes());
    hasher.update(&(commitments.len() as u64).to_be_bytes());
    hasher.update(&(count as u64).to_be_bytes());
    for commitment in commitments {
        hasher.update(commitment);
    }
    let mut i = 0;
    while i < count {
        hasher.update(&commitment_indices[i].to_be_bytes());
        hasher.update(&cell_indices[i].to_be_bytes());
        hasher.update(cells[i]);
        hasher.update(&proofs[i]);
        i += 1;
    }
    Ok(Fr::from_hash(&hasher.finish()).to_bytes())
}

/// Writes a polynomial's values as cells. There are enough for whole cells.
pub fn write_cells(values: &[Fr]) -> Vec<Vec<u8>> {
    let mut cells = Vec::with_capacity(values.len() / FIELD_ELEMENTS_PER_CELL);
    for part in values.chunks(FIELD_ELEMENTS_PER_CELL) {
        let mut cell = Vec::with_capacity(BYTES_PER_CELL);
        for value in part {
            cell.extend_from_slice(&value.to_bytes());
        }
        cells.push(cell);
    }
    cells
}

/// Checks a cell's index and its length.
pub fn check_cell(index: u64, cell: &[u8]) -> Result<(), Error> {
    if index >= CELLS_PER_EXT_BLOB as u64 {
        Err(Error::Index)
    } else if cell.len() != BYTES_PER_CELL {
        Err(Error::Length)
    } else {
        Ok(())
    }
}

/// Finds the distinct commitments, and which of them each cell has. Most
/// cells have the same one as the cell before, or the one after that.
fn find_distinct(commitments: &[[u8; 48]]) -> (Vec<[u8; 48]>, Vec<u64>) {
    let mut distinct: Vec<[u8; 48]> = Vec::new();
    let mut indices = Vec::with_capacity(commitments.len());
    let mut last = 0;
    let mut i = 0;
    while i < commitments.len() {
        let mut tries = 0;
        while tries < distinct.len() && distinct.get(last) != Some(&commitments[i]) {
            last += 1;
            if last >= distinct.len() {
                last = 0;
            }
            tries += 1;
        }
        if tries == distinct.len() {
            last = distinct.len();
            distinct.push(commitments[i]);
        }
        indices.push(last as u64);
        i += 1;
    }
    (distinct, indices)
}

/// The index of all cells, if they have the same.
fn same_column(cell_indices: &[u64]) -> Option<u64> {
    let first = *cell_indices.first()?;
    for index in cell_indices {
        if *index != first {
            return None;
        }
    }
    Some(first)
}

/// What the equations of some cells add up to, each times its own power.
struct Sums {
    /// The factor for each distinct commitment.
    weights: Vec<Fr>,
    /// The powers themselves.
    powers: Vec<Fr>,
    /// Minus the sum of the polynomials that the cells interpolate to.
    interpolation: Vec<Fr>,
}

impl Setup {
    /// A blob's polynomial, from its values to its coefficients.
    pub(crate) fn coefficients(&self, mut values: Vec<Fr>) -> Vec<Fr> {
        self.roots.interpolate(&mut values);
        let scale = Fr::from_u64(values.len() as u64).invert();
        scale_by_powers(&mut values, &scale, &Fr::ONE);
        values
    }

    /// The values of a blob's polynomial at the roots of unity that the blob
    /// doesn't have. They make up the second half of the cells.
    pub(crate) fn extend(&self, coefficients: &[Fr]) -> Vec<Fr> {
        let mut values = coefficients.to_vec();
        scale_by_powers(&mut values, &Fr::ONE, &self.roots.power(1));
        self.roots.evaluate(&mut values);
        values
    }

    /// The cells of a blob. The first half of them is the blob itself.
    pub fn compute_cells(&self, blob: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
        let values = read_blob(blob)?;
        let mut cells = write_cells(&values);
        cells.append(&mut write_cells(&self.extend(&self.coefficients(values))));
        Ok(cells)
    }

    /// Whether every cell is the part at its index of the extended blob that
    /// its commitment belongs to. This holds if there are no cells.
    pub fn verify_cell_kzg_proof_batch(
        &self,
        commitments: &[[u8; 48]],
        cell_indices: &[u64],
        cells: &[&[u8]],
        proofs: &[[u8; 48]],
    ) -> Result<bool, Error> {
        let count = cells.len();
        if commitments.len() != count || cell_indices.len() != count || proofs.len() != count {
            return Err(Error::Length);
        }
        let mut i = 0;
        while i < count {
            check_cell(cell_indices[i], cells[i])?;
            i += 1;
        }
        if count == 0 {
            return Ok(true);
        }
        let (distinct, commitment_indices) = find_distinct(commitments);
        let more = count.saturating_add(FIELD_ELEMENTS_PER_CELL);
        let mut points = Vec::with_capacity(distinct.len().saturating_add(more));
        for commitment in &distinct {
            points.push(read_point(commitment)?);
        }
        let mut decoded = Vec::with_capacity(count);
        for proof in proofs {
            decoded.push(read_point(proof)?);
        }
        let challenge = compute_verify_cell_kzg_proof_batch_challenge(
            &distinct,
            &commitment_indices,
            cell_indices,
            cells,
            proofs,
        )?;
        let ratio = Fr::from_bytes(&challenge).ok_or(Error::FieldElement)?;
        let sums = self.add_cells(
            distinct.len(),
            &commitment_indices,
            cell_indices,
            cells,
            &ratio,
        )?;
        Ok(self.check_cells(points, &decoded, cell_indices, sums))
    }

    /// Reads all cells and adds up their parts of the equation.
    fn add_cells(
        &self,
        commitments: usize,
        commitment_indices: &[u64],
        cell_indices: &[u64],
        cells: &[&[u8]],
        ratio: &Fr,
    ) -> Result<Sums, Error> {
        let mut weights = vec![Fr::ZERO; commitments];
        let mut powers = Vec::with_capacity(cells.len());
        // Cells with the same index have the same points, so their values can
        // be added before one interpolation for all of them.
        let mut columns: Vec<Vec<Fr>> = Vec::with_capacity(CELLS_PER_EXT_BLOB);
        let mut i = 0;
        while i < CELLS_PER_EXT_BLOB {
            columns.push(Vec::new());
            i += 1;
        }
        let mut power = Fr::ONE;
        let mut values = Vec::with_capacity(FIELD_ELEMENTS_PER_CELL);
        i = 0;
        while i < cells.len() && i < cell_indices.len() && i < commitment_indices.len() {
            values.clear();
            read_elements(cells[i], &mut values)?;
            let column = columns.get_mut(cell_indices[i] as usize);
            let weight = weights.get_mut(commitment_indices[i] as usize);
            let (Some(column), Some(weight)) = (column, weight) else {
                return Err(Error::Index);
            };
            if column.is_empty() {
                column.resize(FIELD_ELEMENTS_PER_CELL, Fr::ZERO);
            }
            let mut j = 0;
            while j < column.len() && j < values.len() {
                column[j] = column[j].add(&values[j].mul(&power));
                j += 1;
            }
            *weight = weight.add(&power);
            powers.push(power);
            power = power.mul(ratio);
            i += 1;
        }
        let mut interpolation = vec![Fr::ZERO; FIELD_ELEMENTS_PER_CELL];
        let scale = Fr::from_u64(FIELD_ELEMENTS_PER_CELL as u64).invert();
        i = 0;
        while i < columns.len() {
            let column = &mut columns[i];
            if !column.is_empty() {
                self.roots.interpolate(column);
                // An exponent is below 128, and there are more roots than that.
                let opposite = self.roots.count().wrapping_sub(cell_exponent(i));
                let inverse = self.roots.power(opposite);
                scale_by_powers(column, &scale, &inverse);
                let mut j = 0;
                while j < interpolation.len() && j < column.len() {
                    interpolation[j] = interpolation[j].sub(&column[j]);
                    j += 1;
                }
            }
            i += 1;
        }
        Ok(Sums {
            weights,
            powers,
            interpolation,
        })
    }

    /// The equation for a cell is
    /// `e(proof, s^64) = e(commitment - interpolation + h^64 proof, 1)`, where
    /// its points are h times the roots of unity of order 64. This checks the
    /// sum of them all. `points` starts with the commitments.
    fn check_cells(
        &self,
        mut points: Vec<G1Affine>,
        proofs: &[G1Affine],
        cell_indices: &[u64],
        sums: Sums,
    ) -> bool {
        let powers = &sums.powers[..];
        let Some(monomial) = self.monomial.get(..FIELD_ELEMENTS_PER_CELL) else {
            return false;
        };
        if proofs.len() != cell_indices.len() || proofs.len() != powers.len() {
            return false;
        }
        let mut scalars = sums.weights;
        points.extend_from_slice(monomial);
        scalars.extend_from_slice(&sums.interpolation);
        let proof = msm(proofs, powers).to_affine();
        match same_column(cell_indices) {
            Some(column) => {
                points.push(proof);
                scalars.push(self.cell_power(column as usize));
            }
            None => {
                let mut i = 0;
                while i < proofs.len() {
                    points.push(proofs[i]);
                    scalars.push(powers[i].mul(&self.cell_power(cell_indices[i] as usize)));
                    i += 1;
                }
            }
        }
        let left = msm(&points, &scalars).to_affine();
        pairing_check(&[(left, &self.minus_one), (proof, &self.s_to_cell)])
    }

    /// The 64th power of a cell's points, which all of them share.
    pub(crate) fn cell_power(&self, cell: usize) -> Fr {
        let exponent = cell_exponent(cell).wrapping_mul(FIELD_ELEMENTS_PER_CELL);
        self.roots.power(exponent)
    }
}
