// Getting a blob back from half of its cells.

use crate::blob::read_elements;
use crate::cells::check_cell;
use crate::fft::scale_by_powers;
use crate::{
    CELLS_PER_EXT_BLOB, CellProver, Error, FIELD_ELEMENTS_PER_BLOB, FIELD_ELEMENTS_PER_CELL, Setup,
};
use bls::{Field, Fr, Ring, invert_all};

const EXTENDED: usize = CELLS_PER_EXT_BLOB * FIELD_ELEMENTS_PER_CELL;

/// The value at x of the polynomial that has these zeros.
fn product_at(zeros: &[Fr], x: &Fr) -> Fr {
    let mut product = Fr::ONE;
    for zero in zeros {
        product = product.mul(&x.sub(zero));
    }
    product
}

/// Multiplies each cell's values by the cell's own factor.
fn scale_cells(values: &mut [Fr], factors: &[Fr]) {
    let mut i = 0;
    while i < values.len() && i / FIELD_ELEMENTS_PER_CELL < factors.len() {
        values[i] = values[i].mul(&factors[i / FIELD_ELEMENTS_PER_CELL]);
        i += 1;
    }
}

impl Setup {
    /// The coefficients of the polynomial that has these values. The slice
    /// has all cells in order, and only those with a true flag count.
    ///
    /// With Z for the polynomial that is zero on the missing cells, Z times
    /// the wanted one is known everywhere. It has few enough coefficients to
    /// be determined by that, and Z can be divided out again at points where
    /// it isn't zero. It depends only on the 64th power of a point, and all
    /// points of a cell have the same one.
    fn recover(&self, mut values: Vec<Fr>, is_known: &[bool]) -> Vec<Fr> {
        let mut missing = Vec::new();
        let mut cell = 0;
        while cell < CELLS_PER_EXT_BLOB {
            if is_known.get(cell) != Some(&true) {
                missing.push(self.cell_power(cell));
            }
            cell += 1;
        }
        // The other points are seven times the usual ones.
        let shift = Fr::from_u64(7);
        let shift_power = shift.pow(&[FIELD_ELEMENTS_PER_CELL as u64]);
        let mut factors = Vec::with_capacity(CELLS_PER_EXT_BLOB);
        let mut divisors = Vec::with_capacity(CELLS_PER_EXT_BLOB);
        cell = 0;
        while cell < CELLS_PER_EXT_BLOB {
            let x = self.cell_power(cell);
            factors.push(product_at(&missing, &x));
            divisors.push(product_at(&missing, &x.mul(&shift_power)));
            cell += 1;
        }
        invert_all(&mut divisors);

        let scale = Fr::from_u64(EXTENDED as u64).invert();
        scale_cells(&mut values, &factors);
        self.roots.interpolate(&mut values);
        scale_by_powers(&mut values, &scale, &shift);
        self.roots.evaluate(&mut values);
        scale_cells(&mut values, &divisors);
        self.roots.interpolate(&mut values);
        values.truncate(FIELD_ELEMENTS_PER_BLOB);
        scale_by_powers(&mut values, &scale, &shift.invert());
        values
    }

    fn read_known(
        &self,
        cell_indices: &[u64],
        cells: &[&[u8]],
    ) -> Result<(Vec<Fr>, Vec<bool>), Error> {
        if cell_indices.len() != cells.len()
            || cells.len() < CELLS_PER_EXT_BLOB / 2
            || cells.len() > CELLS_PER_EXT_BLOB
        {
            return Err(Error::Length);
        }
        let mut values = vec![Fr::ZERO; EXTENDED];
        let mut is_known = vec![false; CELLS_PER_EXT_BLOB];
        let mut cell = Vec::with_capacity(FIELD_ELEMENTS_PER_CELL);
        let mut i = 0;
        while i < cells.len() {
            check_cell(cell_indices[i], cells[i])?;
            if i > 0 && cell_indices[i] <= cell_indices[i - 1] {
                return Err(Error::Index);
            }
            cell.clear();
            read_elements(cells[i], &mut cell)?;
            let index = cell_indices[i] as usize;
            let mut place = index.saturating_mul(FIELD_ELEMENTS_PER_CELL);
            for element in &cell {
                let Some(value) = values.get_mut(place) else {
                    return Err(Error::Index);
                };
                *value = *element;
                place = place.saturating_add(1);
            }
            if let Some(is_known) = is_known.get_mut(index) {
                *is_known = true;
            }
            i += 1;
        }
        Ok((values, is_known))
    }
}

impl CellProver {
    /// All cells and their proofs, from at least half of the cells. The
    /// indices have to be in ascending order.
    ///
    /// Nothing checks that the given cells belong together. Check their proofs
    /// first.
    #[allow(clippy::type_complexity)]
    pub fn recover_cells_and_kzg_proofs(
        &self,
        setup: &Setup,
        cell_indices: &[u64],
        cells: &[&[u8]],
    ) -> Result<(Vec<Vec<u8>>, Vec<[u8; 48]>), Error> {
        let (values, is_known) = setup.read_known(cell_indices, cells)?;
        Ok(self.cells_and_proofs(setup, &setup.recover(values, &is_known)))
    }
}
