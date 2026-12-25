// The blobs that come beside blocks: whole ones until Electra (EIP-4844), and
// columns of cells from Fulu on (EIP-7594). Whether they belong to a block, and
// which columns a node keeps.

mod checks;
mod custody;

pub use checks::{
    are_blobs_proved, are_blocks_proved, are_columns_available, are_columns_proved,
    columns_of_group, custody_groups, is_blob_included, is_blob_proved, is_column_included,
    is_column_proved, is_column_whole, is_header_included, is_partial_column_proved,
    which_columns_are_proved,
};
pub use custody::{Custody, validators_custody_requirement};

#[cfg(test)]
mod tests;
