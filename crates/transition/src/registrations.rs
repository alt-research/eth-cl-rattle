// Registrations of post-quantum keys in Heze. On networks that go on to Izar, those of
// validators and builders that leave stay, so that nobody else can take their keys.

use crate::edit::Edit;
use crate::math::Outcome;
use crate::step::Step;
use crate::validators::{address_of, has_execution_credentials, is_active};
use types::{
    BuilderPqRegistration, BuilderPqRegistrationRequest, FAR_FUTURE, Pubkey,
    ValidatorPqRegistration, ValidatorPqRegistrationRequest,
};

impl<'a> Step<'a> {
    fn validator_registration(&self, index: u64) -> Option<usize> {
        let mut i = 0usize;
        for page in self.state.validator_pq_registrations.pages() {
            for registration in page.iter() {
                if registration.validator_index == index {
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    fn builder_registration(&self, pubkey: &Pubkey) -> Option<usize> {
        let mut i = 0usize;
        for page in self.state.builder_pq_registrations.pages() {
            for registration in page.iter() {
                if registration.builder_pubkey == *pubkey {
                    return Some(i);
                }
                i = i.saturating_add(1);
            }
        }
        None
    }

    /// Removes a registration. The last one takes its place.
    pub(crate) fn remove_validator_registration(&mut self, index: u64) -> Outcome {
        if let Some(i) = self.validator_registration(index)
            && let Some(last) = self.state.validator_pq_registrations.pop()
            && i < self.state.validator_pq_registrations.len()
        {
            self.state.validator_pq_registrations.set(i, last)?;
        }
        Ok(())
    }

    pub(crate) fn remove_builder_registration(&mut self, pubkey: &Pubkey) -> Outcome {
        if let Some(i) = self.builder_registration(pubkey)
            && let Some(last) = self.state.builder_pq_registrations.pop()
            && i < self.state.builder_pq_registrations.len()
        {
            self.state.builder_pq_registrations.set(i, last)?;
        }
        Ok(())
    }

    /// Whether another validator registered the same key.
    fn is_key_taken(&self, request: &ValidatorPqRegistrationRequest, index: u64) -> bool {
        for page in self.state.validator_pq_registrations.pages() {
            for registration in page.iter() {
                if registration.validator_index != index
                    && registration.pq_data[..40] == request.pq_data[..40]
                {
                    return true;
                }
            }
        }
        false
    }

    /// Whether a validator registered a key of its own.
    fn has_own_key(&self, index: u64) -> bool {
        for page in self.state.validator_pq_registrations.pages() {
            for registration in page.iter() {
                if registration.validator_index == index {
                    return registration.target_index == index;
                }
            }
        }
        false
    }

    pub fn process_validator_pq_registration(
        &mut self,
        request: &ValidatorPqRegistrationRequest,
    ) -> Outcome {
        let Some(place) = self.find(&request.validator_pubkey) else {
            return Ok(());
        };
        let index = place as u64;
        let validator = self.state.validators.at(place)?;
        if validator.exit_epoch != FAR_FUTURE
            || !has_execution_credentials(&self.s, validator)
            || address_of(&validator.withdrawal_credentials) != request.source_address
        {
            return Ok(());
        }
        let mut pq_data = request.pq_data;
        let mut target_index = index;
        if request.pq_data[..32] != [0; 32] {
            if self.is_key_taken(request, index) {
                return Ok(());
            }
        } else {
            // Instead of a key, it names another validator.
            let mut pubkey = [0; 48];
            pubkey.copy_from_slice(&request.pq_data[32..]);
            let Some(target) = self.find(&pubkey) else {
                return Ok(());
            };
            let taker = self.state.validators.at(target)?;
            if target == place
                || request.sweep_threshold != 0
                || !is_active(taker, self.current_epoch())
                || self.s.keeps_registrations() && taker.exit_epoch != FAR_FUTURE
                || !self.has_own_key(target as u64)
            {
                return Ok(());
            }
            target_index = target as u64;
            pq_data = [0; 80];
        }
        let registration = ValidatorPqRegistration {
            validator_index: index,
            pq_data,
            target_index,
            sweep_threshold: request.sweep_threshold,
            slot: self.state.slot,
        };
        match self.validator_registration(index) {
            Some(i) => self.state.validator_pq_registrations.set(i, registration),
            None => {
                self.state.validator_pq_registrations.push(registration);
                Ok(())
            }
        }
    }

    pub fn process_builder_pq_registration(
        &mut self,
        request: &BuilderPqRegistrationRequest,
    ) -> Outcome {
        let Some(place) = self.find_builder(&request.builder_pubkey) else {
            return Ok(());
        };
        let builder = self.state.builders.at(place)?;
        if builder.withdrawable_epoch != FAR_FUTURE
            || builder.execution_address != request.source_address
        {
            return Ok(());
        }
        for page in self.state.builder_pq_registrations.pages() {
            for registration in page.iter() {
                if registration.pq_data == request.pq_data {
                    return Ok(());
                }
            }
        }
        let registration = BuilderPqRegistration {
            builder_pubkey: request.builder_pubkey,
            pq_data: request.pq_data,
            slot: self.state.slot,
        };
        match self.builder_registration(&request.builder_pubkey) {
            Some(i) => self.state.builder_pq_registrations.set(i, registration),
            None => {
                self.state.builder_pq_registrations.push(registration);
                Ok(())
            }
        }
    }
}
