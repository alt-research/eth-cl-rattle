// What blocks can include once for each validator: exits, proofs that someone
// broke the rules, and withdrawal addresses.

use crate::gate::{Gate, Verdict, must, or_ignore, or_known, or_reject};
use transition::slashing_signatures;
use types::{
    AttesterSlashing, FAR_FUTURE, Fork, ProposerSlashing, SignedBlsToExecutionChange,
    SignedVoluntaryExit,
};

fn is_increasing(list: &[u64]) -> bool {
    let mut i = 1;
    while i < list.len() {
        if list[i - 1] >= list[i] {
            return false;
        }
        i += 1;
    }
    true
}

impl<'a> Gate<'a> {
    /// `voluntary_exit`
    pub fn voluntary_exit(&mut self, signed: &SignedVoluntaryExit) -> Verdict {
        or_ignore(
            !self.is_izar_now(),
            "exits come from the execution layer from Izar on",
        )?;
        let index = signed.message.validator_index;
        if self.seen.exits.contains(&index) {
            // Its exit may come again until a block has it. Afterwards the validator is leaving,
            // and no exit of it can be valid any more, so the Beacon API refuses it.
            self.at_head(|step| {
                or_ignore(
                    must(step.validator(index))?.exit_epoch == FAR_FUTURE,
                    "a validator is leaving already",
                )
            })?;
            return or_known(false, "a validator's exit is known already");
        }
        or_ignore(
            !self.is_future(self.start_of(signed.message.epoch)),
            "an exit isn't valid yet",
        )?;
        self.at_head(|step| {
            or_ignore(
                must(step.validator(index))?.exit_epoch == FAR_FUTURE,
                "a validator is leaving already",
            )?;
            or_ignore(
                !step.s.has(Fork::Electra) || must(step.pending_withdrawal(index))? == 0,
                "a validator still waits for withdrawals",
            )?;
            must(step.check_exit_now(signed))?;
            must(step.settle())
        })?;
        self.seen.exits.insert(index, ());
        Ok(())
    }

    /// `proposer_slashing`
    pub fn proposer_slashing(&mut self, slashing: &ProposerSlashing) -> Verdict {
        let index = slashing.signed_header_1.message.proposer_index;
        or_known(
            !self.seen.proposer_slashings.contains(&index),
            "a proposer's slashing is known already",
        )?;
        self.at_head(|step| {
            must(step.check_proposer_slashing(slashing))?;
            must(step.settle())
        })?;
        self.seen.proposer_slashings.insert(index, ());
        Ok(())
    }

    /// `attester_slashing`. For some time before Izar, none is of use, see
    /// `Spec::slashes_attesters`.
    pub fn attester_slashing(&mut self, slashing: &AttesterSlashing) -> Verdict {
        let end = self.store.s.attester_slashings_disabled_epoch;
        let izar = self.store.s.start_of(Fork::Izar);
        let is_izar = !self.is_future(self.start_of(izar));
        or_ignore(
            is_izar || self.is_future(self.start_of(end)),
            "attesters can't be slashed until Izar",
        )?;
        or_reject(
            !is_izar
                || slashing_signatures(slashing)
                    <= self.store.s.max_attester_slashing_signatures_per_block,
            "a proof against attesters has too many signatures",
        )?;
        let ones = &slashing.attestation_1.attesting_indices[..];
        let others = &slashing.attestation_2.attesting_indices[..];
        or_reject(
            is_increasing(ones) && is_increasing(others),
            "an attestation's indices aren't in order",
        )?;
        let mut both = Vec::new();
        let mut is_new = false;
        let mut i = 0;
        let mut k = 0;
        while i < ones.len() && k < others.len() {
            if ones[i] < others[k] {
                i += 1;
            } else if ones[i] > others[k] {
                k += 1;
            } else {
                is_new = is_new || !self.seen.attester_slashings.contains(&ones[i]);
                both.push(ones[i]);
                i += 1;
            }
        }
        or_known(is_new, "the attesters' slashings are known already")?;
        self.at_head(|step| {
            let slashable = must(step.check_attester_slashing(slashing))?;
            or_reject(!slashable.is_empty(), "nobody can be slashed")?;
            must(step.settle())
        })?;
        for index in both {
            self.seen.attester_slashings.insert(index, ());
        }
        Ok(())
    }

    /// `bls_to_execution_change`
    pub fn credentials_change(&mut self, signed: &SignedBlsToExecutionChange) -> Verdict {
        or_ignore(
            !self.is_izar_now(),
            "withdrawal addresses can't be set from Izar on",
        )?;
        let index = signed.message.validator_index;
        or_known(
            !self.seen.credentials_changes.contains(&index),
            "a validator's withdrawal address is known already",
        )?;
        let capella = self.store.s.start_of(Fork::Capella);
        or_ignore(
            !self.is_future(self.start_of(capella)),
            "there are no withdrawals yet",
        )?;
        self.at_head(|step| {
            must(step.check_credentials_change(signed))?;
            must(step.settle())
        })?;
        self.seen.credentials_changes.insert(index, ());
        Ok(())
    }
}
