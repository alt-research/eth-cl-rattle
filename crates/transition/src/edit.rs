// Single elements of the state's long lists.

use crate::math::{Invalid, Outcome};
use types::{Capacity, Ssz, Tracked};

pub trait Edit<T> {
    /// An element, to look at.
    fn at(&self, i: usize) -> Outcome<&T>;

    /// Gives an element for changes.
    fn edit(&mut self, i: usize) -> Outcome<&mut T>;

    /// Replaces an element.
    fn set(&mut self, i: usize, item: T) -> Outcome;
}

impl<T: Ssz + Clone + PartialEq, C: Capacity> Edit<T> for Tracked<T, C> {
    fn at(&self, i: usize) -> Outcome<&T> {
        match self.get(i) {
            Some(item) => Ok(item),
            None => Err(Invalid::SHORT),
        }
    }

    fn edit(&mut self, i: usize) -> Outcome<&mut T> {
        match self.get_mut(i) {
            Some(item) => Ok(item),
            None => Err(Invalid::SHORT),
        }
    }

    fn set(&mut self, i: usize, item: T) -> Outcome {
        *self.edit(i)? = item;
        Ok(())
    }
}
