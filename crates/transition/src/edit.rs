// Changes to single elements of the state's long lists.

use crate::math::{Invalid, Outcome};
use types::{Capacity, Ssz, Tracked};

pub trait Edit<T> {
    /// Gives an element for changes.
    fn edit(&mut self, i: usize) -> Outcome<&mut T>;

    /// Replaces an element.
    fn set(&mut self, i: usize, item: T) -> Outcome;
}

impl<T: Ssz, C: Capacity> Edit<T> for Tracked<T, C> {
    fn edit(&mut self, i: usize) -> Outcome<&mut T> {
        match self.open(i).get_mut(i) {
            Some(item) => Ok(item),
            None => Err(Invalid::SHORT),
        }
    }

    fn set(&mut self, i: usize, item: T) -> Outcome {
        *self.edit(i)? = item;
        Ok(())
    }
}
