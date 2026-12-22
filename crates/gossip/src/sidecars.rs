// Blobs, columns of cells, and parts of columns.

use crate::gate::{Gate, Refusal, Verdict, or_ignore, or_known, or_reject};
use kzg::Setup;
use sidecars::{
    is_blob_included, is_blob_proved, is_column_included, is_column_proved, is_column_whole,
    is_header_included, is_partial_column_proved,
};
use transition::math::remainder;
use types::network::{
    BlobSidecar, DataColumnSidecar, PartialDataColumnGroupId, PartialDataColumnHeader,
    PartialDataColumnSidecar,
};
use types::{Fork, Pubkey, Root, Ssz};

fn slot_of(sidecar: &DataColumnSidecar) -> u64 {
    if sidecar.beacon_block_root == [0; 32] {
        sidecar.signed_block_header.message.slot
    } else {
        sidecar.slot
    }
}

impl<'a> Gate<'a> {
    /// `blob_sidecar_{subnet}`, in Deneb and Electra
    pub fn blob(&mut self, sidecar: &BlobSidecar, subnet: u64, setup: &Setup) -> Verdict {
        let header = &sidecar.signed_block_header.message;
        let key = (header.slot, header.proposer_index, sidecar.index);
        or_known(!self.seen.blobs.contains(&key), "a blob is known already")?;
        let epoch = self.store.epoch_of(header.slot);
        let s = self.store.s.at(self.store.s.fork_at(epoch));
        or_reject(
            sidecar.index < s.max_blobs(epoch),
            "a blob's index is too large",
        )?;
        let subnets = if s.has(Fork::Electra) {
            s.blob_sidecar_subnet_count_electra
        } else {
            s.blob_sidecar_subnet_count
        };
        or_reject(
            subnets > 0 && remainder(sidecar.index, subnets) == subnet,
            "a blob is on the wrong subnet",
        )?;
        or_reject(
            is_blob_included(&s, sidecar),
            "a blob's commitment isn't in its block",
        )?;
        self.check_header(&sidecar.signed_block_header)?;
        or_reject(
            is_blob_proved(setup, sidecar),
            "a blob isn't what its commitment says",
        )?;
        self.seen.blobs.insert(key, ());
        Ok(())
    }

    fn is_column_subnet(&self, column: u64, subnet: u64) -> bool {
        let subnets = self.store.s.data_column_sidecar_subnet_count;
        subnets > 0 && remainder(column, subnets) == subnet
    }

    /// `data_column_sidecar_{subnet}`, in Fulu and after
    pub fn column(&mut self, sidecar: &DataColumnSidecar, subnet: u64, setup: &Setup) -> Verdict {
        let commitments = self.column_before_proof(sidecar, subnet)?;
        self.column_after_proof(sidecar, is_column_proved(setup, sidecar, &commitments))
    }

    /// The first part of `column`: all but the proof of the cells, which takes the longest and
    /// less for many columns at once. Gives the commitments that they have to fit. The second
    /// part has to follow.
    pub fn column_before_proof(
        &mut self,
        sidecar: &DataColumnSidecar,
        subnet: u64,
    ) -> Verdict<Vec<Pubkey>> {
        or_reject(
            self.is_column_subnet(sidecar.index, subnet),
            "a column is on the wrong subnet",
        )?;
        self.is_new_column(sidecar)?;
        let slot = slot_of(sidecar);
        let s = self
            .store
            .s
            .at(self.store.s.fork_at(self.store.epoch_of(slot)));
        if s.has(Fork::Gloas) {
            or_ignore(!self.is_future(slot), "a column is from the future")?;
            let commitments = self.commitments_of(&sidecar.beacon_block_root, slot)?;
            or_reject(
                is_column_whole(&s, sidecar, &commitments),
                "a column isn't whole",
            )?;
            return Ok(commitments);
        }
        or_reject(
            is_column_whole(&s, sidecar, &sidecar.kzg_commitments),
            "a column isn't whole",
        )?;
        or_reject(
            is_column_included(&s, sidecar),
            "a column's commitments aren't in its block",
        )?;
        self.check_header(&sidecar.signed_block_header)?;
        Ok(sidecar.kzg_commitments.to_vec())
    }

    /// The second part of `column`, with whether the cells were proved. Another message with
    /// the same column can have come between the two.
    pub fn column_after_proof(&mut self, sidecar: &DataColumnSidecar, is_proved: bool) -> Verdict {
        or_reject(is_proved, "a column isn't what its commitments say")?;
        self.is_new_column(sidecar)?;
        let slot = slot_of(sidecar);
        if self.names_block(slot) {
            let key = (slot, sidecar.beacon_block_root, sidecar.index);
            self.seen.block_columns.insert(key, ());
        } else {
            let proposer = sidecar.signed_block_header.message.proposer_index;
            self.seen
                .columns
                .insert((slot, proposer, sidecar.index), ());
        }
        Ok(())
    }

    /// Whether the columns of a slot name their block, as from Gloas on, instead of having its
    /// header.
    fn names_block(&self, slot: u64) -> bool {
        self.store.s.fork_at(self.store.epoch_of(slot)) >= Fork::Gloas
    }

    fn is_new_column(&self, sidecar: &DataColumnSidecar) -> Verdict {
        let slot = slot_of(sidecar);
        let is_new = if self.names_block(slot) {
            let key = (slot, sidecar.beacon_block_root, sidecar.index);
            !self.seen.block_columns.contains(&key)
        } else {
            let proposer = sidecar.signed_block_header.message.proposer_index;
            !self.seen.columns.contains(&(slot, proposer, sidecar.index))
        };
        or_known(is_new, "a column is known already")
    }

    /// The blobs that the bid in a known block of a slot promises.
    fn commitments_of(&self, root: &Root, slot: u64) -> Verdict<Vec<Pubkey>> {
        let entry = self.entry(self.known(root)?)?;
        or_reject(
            entry.slot == slot,
            "a column is for another slot than its block",
        )?;
        let bid = &entry.state().latest_execution_payload_bid;
        Ok(bid.blob_kzg_commitments.to_vec())
    }

    /// Checks what comes before the parts of columns, in Fulu.
    fn partial_header(&mut self, header: &PartialDataColumnHeader, root: &Root) -> Verdict {
        if let Some(before) = self.seen.partial_headers.get(root) {
            or_reject(before == header, "a block has two headers for its columns")?;
        }
        let message = &header.signed_block_header.message;
        or_reject(
            message.root(&self.store.s) == *root,
            "a header is for another block",
        )?;
        let epoch = self.store.epoch_of(message.slot);
        let s = self.store.s.at(self.store.s.fork_at(epoch));
        let count = header.kzg_commitments.len() as u64;
        or_reject(
            count > 0 && count <= s.max_blobs(epoch),
            "a block has no columns, or too many blobs",
        )?;
        or_reject(
            is_header_included(&s, header),
            "a header's commitments aren't in its block",
        )?;
        self.check_header(&header.signed_block_header)?;
        self.seen.on_partial_header(*root, header.clone());
        Ok(())
    }

    /// Parts of columns on `data_column_sidecar_{subnet}`, in Fulu and after
    pub fn partial_column(
        &mut self,
        sidecar: &PartialDataColumnSidecar,
        group: &PartialDataColumnGroupId,
        column: u64,
        setup: &Setup,
    ) -> Verdict {
        let root = &group.beacon_block_root;
        let count = sidecar.cells_present_bitmap.count();
        or_reject(
            count > 0 || !sidecar.header.is_empty(),
            "a part of a column is empty",
        )?;
        or_reject(
            sidecar.partial_column.len() == count && sidecar.kzg_proofs.len() == count,
            "a part of a column has the wrong number of cells",
        )?;
        // Groups have a slot from Gloas on.
        let is_gloas = self.store.s.fork_at(self.store.epoch_of(group.slot)) >= Fork::Gloas;
        let commitments = if is_gloas {
            self.commitments_of(root, group.slot)?
        } else {
            if let Some(header) = sidecar.header.first() {
                self.partial_header(header, root)?;
            }
            if count == 0 {
                return Ok(());
            }
            let Some(header) = self.seen.partial_headers.get(root) else {
                return Err(Refusal::Ignore("a part of a column comes without a header"));
            };
            let slot = header.signed_block_header.message.slot;
            or_ignore(!self.is_future(slot), "a column is from the future")?;
            or_ignore(
                slot > self.finalized_slot(),
                "a column is older than what is final",
            )?;
            header.kzg_commitments.to_vec()
        };
        or_reject(
            sidecar.cells_present_bitmap.len() == commitments.len(),
            "a part of a column is of another size",
        )?;
        or_reject(
            is_partial_column_proved(setup, column, sidecar, &commitments),
            "a column isn't what its commitments say",
        )
    }
}
