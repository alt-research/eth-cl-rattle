// The endpoints for validators, with a node that makes its answers up.

use super::{Small, exchange, get, get_as, payloads, small, split};
use crate::contents::{BlockContents, SignedBlockContents};
use crate::*;
use json::Json;
use types::builder::{BlindedBeaconBlock, SignedBlindedBeaconBlock, SignedValidatorRegistration};
use types::network::*;
use types::{
    Address, Aside, Attestation, AttestationData, BeaconBlock, Bits, Capacity,
    ExecutionPayloadEnvelope, Extra, FAR_FUTURE, Fork, PayloadAttestation, PayloadAttestationData,
    Pubkey, Reveal, Root, Seq, Shape, Signature, SignedBeaconBlock, SignedVoluntaryExit, Spec, Ssz,
    Validator, encode,
};

pub const SSZ: &str = "application/octet-stream";
pub const JSON: &str = "application/json";

/// What the made up node was asked, and what it shall say.
#[derive(Default)]
pub struct Serving {
    /// Says this to everything.
    pub refusal: Option<Refusal>,
    /// Says the refusal only to these of the things that are handed in.
    pub only: Vec<usize>,
    /// A block that is taken is of no use.
    pub is_useless: bool,
    pub asked: Vec<String>,
    pub handed: Vec<Handed>,
    pub blocks: Vec<SignedContents>,
    pub envelopes: Vec<SignedEnvelope>,
    pub blinded: Vec<SignedBlinded>,
    /// What had to be checked of the blocks and the payloads.
    pub levels: Vec<Level>,
    pub registrations: Vec<types::builder::SignedValidatorRegistration>,
    /// There is a block in the slot that the payload committee asks for.
    pub has_block: bool,
    /// The builders' preferences that were handed in, and how often the node says that it is
    /// still at them before it answers.
    pub builder_preferences: Vec<types::builder::BuilderPreferencesEntry>,
    pub rounds: u64,
    pub failures: Option<Vec<(u64, String)>>,
    /// The slots of the blocks that went to builders, and the address that came with each.
    pub to_builders: Vec<(u64, Option<String>)>,
}

impl Small {
    pub fn hears(&mut self, asked: String) -> Result<(), Refusal> {
        self.serving.asked.push(asked);
        match &self.serving.refusal {
            Some(refusal) if self.serving.only.is_empty() => Err(refusal.clone()),
            _ => Ok(()),
        }
    }

    fn duties<T>(&self, list: Vec<T>) -> Duties<T> {
        Duties {
            dependent_root: [0xd; 32],
            is_optimistic: true,
            list,
        }
    }
}

impl Validating for Small {
    fn vote_duties(&mut self, epoch: u64, indices: &[u64]) -> Result<Duties<VoteDuty>, Refusal> {
        self.hears(format!("votes {epoch} {indices:?}"))?;
        let mut list = Vec::new();
        for index in indices {
            let mut pubkey = [0xa; 48];
            if self.spec.has(Fork::Izar) {
                pubkey[..8].fill(0);
            }
            list.push(VoteDuty {
                pubkey,
                validator_index: *index,
                committee_index: 1,
                committee_length: 2,
                committees_at_slot: 3,
                position: 4,
                slot: 5,
            });
        }
        Ok(self.duties(list))
    }

    fn block_duties(&mut self, epoch: u64, version: u8) -> Result<Duties<BlockDuty>, Refusal> {
        self.hears(format!("blocks {epoch} v{version}"))?;
        let duty = BlockDuty {
            pubkey: [0xa; 48],
            validator_index: 6,
            slot: 7,
        };
        Ok(self.duties(vec![duty, duty]))
    }

    fn sync_duties(&mut self, epoch: u64, indices: &[u64]) -> Result<Duties<SyncDuty>, Refusal> {
        self.hears(format!("sync {epoch} {indices:?}"))?;
        Ok(self.duties(vec![SyncDuty {
            pubkey: [0xa; 48],
            validator_index: 6,
            positions: vec![1, 30],
        }]))
    }

    fn vote_data(&mut self, slot: u64, committee: u64) -> Result<AttestationData, Refusal> {
        self.hears(format!("data {slot} {committee}"))?;
        let mut data = AttestationData::zero(&self.spec);
        data.slot = slot;
        data.beacon_block_root = [5; 32];
        Ok(data)
    }

    fn aggregate(
        &mut self,
        data_root: &Root,
        slot: u64,
        committee: u64,
    ) -> Result<(Fork, Attestation), Refusal> {
        self.hears(format!("aggregate {} {slot} {committee}", data_root[0]))?;
        Ok((self.spec.fork, attestation(&self.spec)))
    }

    fn contribution(
        &mut self,
        slot: u64,
        subcommittee: u64,
        block_root: &Root,
    ) -> Result<SyncCommitteeContribution, Refusal> {
        self.hears(format!(
            "contribution {slot} {subcommittee} {}",
            block_root[0]
        ))?;
        Ok(contribution(&self.spec).message.contribution)
    }

    fn new_block(
        &mut self,
        slot: u64,
        reveal: Reveal,
        graffiti: &Root,
        wishes: &Wishes,
    ) -> Result<NewBlock, Refusal> {
        let last = match &reveal {
            Reveal::Signature(signature) => signature[95],
            Reveal::Secret(proof) => proof[32][39],
        };
        self.hears(format!(
            "new block {slot} {last} {} {} {}",
            graffiti[0], wishes.boost_factor, wishes.min_bid
        ))?;
        let s = &self.spec;
        // The largest boost factor gets a builder's payload, where there are builders.
        let blinded =
            (wishes.boost_factor == u64::MAX && s.has(Fork::Bellatrix) && !s.has(Fork::Gloas))
                .then(|| {
                    let mut blinded = types::builder::BlindedBeaconBlock::zero(s);
                    blinded.slot = slot;
                    blinded.body.execution_payload_header.gas_limit = 7;
                    blinded
                });
        let mut payload_value = [0; 32];
        payload_value[30] = 1;
        let signed = signed_contents(&self.spec);
        Ok(NewBlock {
            fork: self.spec.fork,
            block: signed.signed.message,
            proofs: signed.proofs,
            blobs: signed.blobs,
            payload_value,
            envelope: self
                .spec
                .has(Fork::Gloas)
                .then(|| payloads::envelope(&self.spec).message),
            blinded,
            builder_url: None,
        })
    }

    fn payload_duties(
        &mut self,
        epoch: u64,
        indices: &[u64],
    ) -> Result<Duties<PayloadDuty>, Refusal> {
        self.hears(format!("payloads {epoch} {indices:?}"))?;
        Ok(self.duties(vec![PayloadDuty {
            pubkey: [0xa; 48],
            validator_index: 6,
            slot: 7,
        }]))
    }

    fn payload_data(&mut self, slot: u64) -> Result<Option<PayloadAttestationData>, Refusal> {
        self.hears(format!("payload data {slot}"))?;
        Ok(self.serving.has_block.then(|| payloads::data(slot)))
    }

    fn payload_votes(&mut self, slot: Option<u64>) -> Result<Vec<PayloadAttestation>, Refusal> {
        self.hears(format!("payload votes {slot:?}"))?;
        Ok(vec![payloads::attestation(&self.spec); 2])
    }

    fn preferences(
        &mut self,
        slot: Option<u64>,
        dependent_root: Option<&Root>,
    ) -> Result<Vec<SignedProposerPreferences>, Refusal> {
        let dependent = dependent_root.map(|root| root[0]);
        self.hears(format!("preferences {slot:?} {dependent:?}"))?;
        Ok(vec![payloads::preferences()])
    }

    /// Takes the entries that can be read, and refuses those whose slot is 0. The answer comes
    /// in the third round.
    fn submit_preferences(
        &mut self,
        fork: Fork,
        entries: Vec<Result<types::builder::BuilderPreferencesEntry, String>>,
    ) -> Result<Vec<(u64, String)>, Refusal> {
        self.hears(format!(
            "builder preferences {} {}",
            fork.name(),
            entries.len()
        ))?;
        let mut failures = Vec::new();
        for (at, entry) in entries.into_iter().enumerate() {
            match entry {
                Ok(entry) if entry.auth.message.slot == 0 => {
                    failures.push((at as u64, "slot 0 is over".to_string()));
                }
                Ok(entry) => self.serving.builder_preferences.push(entry),
                Err(reason) => failures.push((at as u64, reason)),
            }
        }
        self.serving.rounds = 0;
        self.serving.failures = Some(failures);
        Err(Refusal::Later(77))
    }

    fn preferences_submitted(&mut self, ticket: u64) -> Result<Vec<(u64, String)>, Refusal> {
        self.hears(format!("builder preferences {ticket}"))?;
        self.serving.rounds += 1;
        if self.serving.rounds < 3 {
            return Err(Refusal::Later(ticket));
        }
        match self.serving.failures.take() {
            Some(failures) => Ok(failures),
            None => Err(Refusal::Failed("nothing was handed in".to_string())),
        }
    }

    fn new_envelope(
        &mut self,
        slot: u64,
        block_root: &Root,
    ) -> Result<ExecutionPayloadEnvelope, Refusal> {
        self.hears(format!("envelope {slot} {}", block_root[0]))?;
        Ok(payloads::envelope(&self.spec).message)
    }

    fn take_envelope(&mut self, envelope: SignedEnvelope, level: Level) -> Result<bool, Refusal> {
        self.hears("envelope".to_string())?;
        self.serving.levels.push(level);
        self.serving.envelopes.push(envelope);
        Ok(!self.serving.is_useless)
    }

    fn hand_to_builder(&mut self, signed: &SignedBeaconBlock, url: Option<&str>) {
        let handed = (signed.message.slot, url.map(str::to_string));
        self.serving.to_builders.push(handed);
    }

    fn take_block(&mut self, contents: SignedContents, level: Level) -> Result<bool, Refusal> {
        self.hears("block".to_string())?;
        self.serving.levels.push(level);
        self.serving.blocks.push(contents);
        Ok(!self.serving.is_useless)
    }

    fn take_blinded(&mut self, blinded: SignedBlinded, level: Level) -> Result<bool, Refusal> {
        self.hears("blinded".to_string())?;
        self.serving.levels.push(level);
        self.serving.blinded.push(blinded);
        Ok(!self.serving.is_useless)
    }

    fn register(
        &mut self,
        registrations: &[types::builder::SignedValidatorRegistration],
    ) -> Result<(), Refusal> {
        self.hears("register".to_string())?;
        self.serving.registrations.extend_from_slice(registrations);
        Ok(())
    }

    fn take(&mut self, handed: Handed) -> Result<(), Refusal> {
        let at = self.serving.asked.len();
        self.hears("handed".to_string())?;
        if let Some(refusal) = &self.serving.refusal
            && self.serving.only.contains(&at)
        {
            return Err(refusal.clone());
        }
        self.serving.handed.push(handed);
        Ok(())
    }

    fn join_committees(&mut self, wishes: &[CommitteeWish]) -> Result<(), Refusal> {
        self.hears(format!("{wishes:?}"))
    }

    fn join_sync_committees(&mut self, wishes: &[SyncWish]) -> Result<(), Refusal> {
        self.hears(format!("{wishes:?}"))
    }

    fn prepare(&mut self, recipients: &[(u64, Address)]) -> Result<(), Refusal> {
        self.hears(format!("{recipients:?}"))
    }

    fn liveness(&mut self, epoch: u64, indices: &[u64]) -> Result<Vec<bool>, Refusal> {
        self.hears(format!("liveness {epoch} {indices:?}"))?;
        Ok(indices.iter().map(|index| index % 2 == 1).collect())
    }
}

/// Bits of which some are set.
pub fn bits<C: Capacity>(s: &Spec, length: usize) -> Bits<C> {
    let length = match C::shape(s) {
        Shape::Vector(length) => length as usize,
        _ => length,
    };
    let mut bits = Bits::zeros(length);
    for at in (0..length).step_by(3) {
        bits.set(at, true);
    }
    bits
}

fn data() -> AttestationData {
    AttestationData {
        slot: 8,
        index: 0,
        beacon_block_root: [1; 32],
        source: types::Checkpoint {
            epoch: 0,
            root: [2; 32],
        },
        target: types::Checkpoint {
            epoch: 1,
            root: [3; 32],
        },
    }
}

pub fn attestation(s: &Spec) -> Attestation {
    let mut attestation = Attestation {
        aggregation_bits: bits(s, 13),
        data: data(),
        signature: [0; 96],
        committee_bits: bits(s, 0),
        pq_signatures: Seq::new(Vec::new()),
    };
    if s.has(Fork::Izar) {
        attestation.pq_signatures.push(pq_signature(4));
    } else {
        attestation.signature = [4; 96];
    }
    attestation
}

fn pq_signature(byte: u8) -> types::PqSignature {
    Seq::new(vec![byte; 2264])
}

fn vote(index: u64) -> SingleAttestation {
    SingleAttestation {
        committee_index: 1,
        attester_index: index,
        data: data(),
        signature: [5; 96],
        pq_signature: Seq::new(Vec::new()),
    }
}

fn aggregate(s: &Spec) -> SignedAggregateAndProof {
    SignedAggregateAndProof {
        message: AggregateAndProof {
            aggregator_index: u64::MAX,
            aggregate: attestation(s),
            selection_proof: [6; 96],
        },
        signature: [7; 96],
    }
}

fn sync_message(index: u64) -> SyncCommitteeMessage {
    SyncCommitteeMessage {
        slot: 8,
        beacon_block_root: [8; 32],
        validator_index: index,
        signature: [9; 96],
    }
}

fn contribution(s: &Spec) -> SignedContributionAndProof {
    SignedContributionAndProof {
        message: ContributionAndProof {
            aggregator_index: 3,
            contribution: SyncCommitteeContribution {
                slot: 8,
                beacon_block_root: [1; 32],
                subcommittee_index: 2,
                aggregation_bits: bits(s, 0),
                signature: [2; 96],
            },
            selection_proof: [3; 96],
        },
        signature: [4; 96],
    }
}

pub fn exit() -> SignedVoluntaryExit {
    SignedVoluntaryExit {
        message: types::VoluntaryExit {
            epoch: 1,
            validator_index: 2,
        },
        signature: [3; 96],
    }
}

/// A block with something in each of its lists, as far as its fork has them.
pub fn signed_block(s: &Spec) -> SignedBeaconBlock {
    let mut signed = SignedBeaconBlock::zero(s);
    if s.has(Fork::Izar) {
        signed.pq_signature = pq_signature(0xb);
    } else {
        signed.signature = [0xb; 96];
    }
    let block = &mut signed.message;
    block.slot = 8;
    block.proposer_index = 9;
    let body = &mut block.body;
    body.graffiti = [0xc; 32];
    body.proposer_slashings.push(Ssz::zero(s));
    body.attestations.push(attestation(s));
    if !s.has(Fork::Izar) {
        body.voluntary_exits.push(exit());
    }
    if s.has(Fork::Altair) && !s.has(Fork::Izar) {
        body.sync_aggregate.sync_committee_bits = bits(s, 0);
    }
    if s.fork < Fork::Electra {
        body.deposits.push(Ssz::zero(s));
    }
    if s.has(Fork::Bellatrix) && !s.has(Fork::Gloas) {
        let payload = &mut body.execution_payload;
        payload.extra_data = Seq::new(b"hello".to_vec());
        payload.base_fee_per_gas = [0xff; 32];
        payload.transactions.push(Seq::new(vec![1, 2, 3]));
        payload.transactions.push(Seq::new(Vec::new()));
        if s.has(Fork::Capella) {
            payload.withdrawals.push(Ssz::zero(s));
        }
    }
    if s.has(Fork::Deneb) && !s.has(Fork::Gloas) {
        body.blob_kzg_commitments.push([0xe; 48]);
    }
    if s.has(Fork::Electra) && !s.has(Fork::Gloas) {
        body.execution_requests.deposits.push(Ssz::zero(s));
        body.execution_requests.consolidations.push(Ssz::zero(s));
    }
    signed
}

fn has_blobs(s: &Spec) -> bool {
    s.has(Fork::Deneb) && !s.has(Fork::Gloas)
}

pub fn signed_contents(s: &Spec) -> SignedContents {
    let mut contents = SignedContents {
        fork: s.fork,
        signed: signed_block(s),
        proofs: Vec::new(),
        blobs: Vec::new(),
    };
    if has_blobs(s) {
        contents.proofs = vec![[1; 48], [2; 48]];
        contents.blobs = vec![vec![7; 131_072]];
    }
    contents
}

/// What a validator client sends, made by hand.
pub fn contents_as_ssz(s: &Spec, contents: &SignedContents) -> Vec<u8> {
    let signed = encode(s, &contents.signed);
    if !has_blobs(s) {
        return signed;
    }
    let proofs = 12 + signed.len();
    let blobs = proofs + contents.proofs.len() * 48;
    let mut out = Vec::new();
    for place in [12, proofs, blobs] {
        out.extend_from_slice(&(place as u32).to_le_bytes());
    }
    out.extend_from_slice(&signed);
    for proof in &contents.proofs {
        out.extend_from_slice(proof);
    }
    for blob in &contents.blobs {
        out.extend_from_slice(blob);
    }
    out
}

fn contents_as_json(s: &Spec, contents: &SignedContents) -> Vec<u8> {
    let signed = String::from_utf8(to_json(s, &contents.signed)).unwrap();
    if !has_blobs(s) {
        return signed.into_bytes();
    }
    let mut lists = Vec::new();
    let proofs = contents.proofs.iter().map(|proof| json::to_hex(proof));
    let blobs = contents.blobs.iter().map(|blob| json::to_hex(blob));
    for list in [proofs.collect::<Vec<_>>(), blobs.collect::<Vec<_>>()] {
        lists.push(format!("[\"{}\"]", list.join("\",\"")));
    }
    let (proofs, blobs) = (&lists[0], &lists[1]);
    format!(r#"{{"blobs":{blobs},"signed_block":{signed},"kzg_proofs":{proofs}}}"#).into_bytes()
}

/// A request with a body. `fields` are more lines for the head.
pub fn posted(path: &str, fields: &str, body: &[u8]) -> Vec<u8> {
    let length = body.len();
    let head =
        format!("POST {path} HTTP/1.1\r\nHost: a\r\n{fields}Content-Length: {length}\r\n\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(body);
    bytes
}

pub fn post_as(node: &mut Small, path: &str, fields: &str, body: &[u8]) -> (u16, String) {
    let (status, _, body) = split(&exchange(node, &posted(path, fields, body)).0);
    (status, String::from_utf8(body).unwrap())
}

pub fn post(node: &mut Small, path: &str, body: &str) -> (u16, String) {
    let fields = "Content-Type: application/json; charset=utf-8\r\n";
    post_as(node, path, fields, body.as_bytes())
}

/// With the header that names the fork.
pub fn post_versioned(node: &mut Small, path: &str, form: &str, body: &[u8]) -> (u16, String) {
    let fork = node.spec.fork.name();
    let fields = format!("Content-Type: {form}\r\nEth-Consensus-Version: {fork}\r\n");
    post_as(node, path, &fields, body)
}

pub fn error(status: u16, message: &str) -> (u16, String) {
    let body = format!(r#"{{"code":{status},"message":"{message}"}}"#);
    (status, body)
}

pub fn empty(status: u16) -> (u16, String) {
    (status, String::new())
}

/// Stands for a list without a limit.
#[derive(Clone, Copy, PartialEq)]
pub struct Any;

pub fn list<T: ToJson>(s: &Spec, items: Vec<T>) -> String {
    String::from_utf8(to_json(s, &Seq::<_, Any>::new(items))).unwrap()
}

/// Reads what was written, and compares both the value and the text.
pub fn round_trip<T: ToJson + FromJson + Ssz>(s: &Spec, value: &T) {
    let text = to_json(s, value);
    let back = T::from_json(s, &json::parse(&text).unwrap()).unwrap();
    assert!(to_json(s, &back) == text);
    assert!(encode(s, &back) == encode(s, value));
}

#[test]
fn there_and_back() {
    for fork in types::FORKS {
        for s in [Spec::minimal(fork), Spec::mainnet(fork)] {
            let mut vote = vote(1);
            if fork == Fork::Izar {
                vote.pq_signature = pq_signature(5);
            }
            round_trip(&s, &vote);
            round_trip(&s, &aggregate(&s));
            round_trip(&s, &sync_message(1));
            round_trip(&s, &contribution(&s));
            round_trip(&s, &exit());
            round_trip(&s, &signed_block(&s));
            if s.max_committees_per_slot == 4 {
                round_trip(&s, &types::BeaconState::zero(&s));
                round_trip(&s, &types::SignedExecutionPayloadEnvelope::zero(&s));
                round_trip(&s, &types::light::LightClientFinalityUpdate::zero(&s));
            }
        }
    }
}

#[test]
fn wrong_json() {
    let s = Spec::minimal(Fork::Fulu);
    let text = String::from_utf8(to_json(&s, &signed_block(&s))).unwrap();
    let place = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        let changed = json::parse(text.replacen(from, to, 1).as_bytes()).unwrap();
        match SignedBeaconBlock::from_json(&s, &changed) {
            Ok(_) => "fine".to_string(),
            Err(Misread(place)) => place,
        }
    };
    let wide = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    let fee = ".message.body.execution_payload.base_fee_per_gas";
    assert_eq!(
        place("\"slot\":\"8\"", "\"slot\":\"8\",\"more\":[]"),
        "fine"
    );
    assert_eq!(place("\"slot\":\"8\"", "\"slot\":8"), ".message.slot");
    assert_eq!(place("\"slot\":\"8\"", "\"slot\":\"+8\""), ".message.slot");
    assert_eq!(place("\"slot\":\"8\"", "\"slot\":\"\""), ".message.slot");
    assert_eq!(place("\"slot\":\"8\"", "\"plot\":\"8\""), ".message.slot");
    assert_eq!(place("\"0x0b0b", "\"0b0b"), ".signature");
    assert_eq!(place("\"0x0b0b", "\"0x0b"), ".signature");
    assert_eq!(place("\"0x0c0c", "\"0x0c0"), ".message.body.graffiti");
    assert_eq!(place(wide, "0"), "fine");
    assert_eq!(place(wide, "00000000000000000000000000000000000"), "fine");
    assert_eq!(place(wide, ""), fee);
    assert_eq!(place(wide, "0x1"), fee);
    assert_eq!(place(wide, &format!("{}6", &wide[..77])), fee);
    assert_eq!(place(wide, &format!("{wide}0")), fee);
    assert_eq!(
        place("\"index\":\"0\"", "\"index\":0"),
        ".message.body.attestations[0].data.index"
    );
    // More than there may be.
    assert_eq!(
        place("[\"0x010203\",\"0x\"]", "[\"0x010203\",\"\"]"),
        ".message.body.execution_payload.transactions[1]"
    );
    let extra = "\"extra_data\":\"0x68656c6c6f\"";
    let long = format!("\"extra_data\":\"0x{}\"", "00".repeat(33));
    assert_eq!(
        place(extra, &long),
        ".message.body.execution_payload.extra_data"
    );
    let one = "{\"epoch\":\"1\",\"validator_index\":\"2\"}";
    assert_eq!(
        place(one, "[]"),
        ".message.body.voluntary_exits[0].message.epoch"
    );
    let bits = json::parse(b"\"0x00\"").unwrap();
    assert!(Bits::<types::shape::AggregationBits>::from_json(&s, &bits).is_err());
    let roots = json::parse(b"[]").unwrap();
    assert!(Seq::<Root, types::shape::HistoricalRootCount>::from_json(&s, &roots).is_err());
}

#[test]
fn duties() {
    let mut node = small(Fork::Fulu);
    let (root, key) = ("0d".repeat(32), "0a".repeat(48));
    let start = format!(r#"{{"dependent_root":"0x{root}","execution_optimistic":true,"data":["#);
    let duty = |index: u64| {
        format!(
            r#"{{"pubkey":"0x{key}","validator_index":"{index}","committee_index":"1","committee_length":"2","committees_at_slot":"3","validator_committee_index":"4","slot":"5"}}"#
        )
    };
    let path = "/eth/v1/validator/duties/attester/3";
    let wanted = format!("{start}{},{}]}}", duty(9), duty(8));
    assert_eq!(post(&mut node, path, r#"["9","8"]"#), (200, wanted));
    assert_eq!(post(&mut node, path, "[]"), (200, format!("{start}]}}")));
    // Each is asked for once, however often it is named.
    post(&mut node, path, r#"["9","8","9","10","8"]"#);

    let duty = format!(r#"{{"pubkey":"0x{key}","validator_index":"6","slot":"7"}}"#);
    assert_eq!(
        get(&mut node, "/eth/v1/validator/duties/proposer/4"),
        (200, format!("{start}{duty},{duty}]}}"))
    );
    assert_eq!(
        get(&mut node, "/eth/v2/validator/duties/proposer/4"),
        (200, format!("{start}{duty},{duty}]}}"))
    );
    assert_eq!(
        post(&mut node, "/eth/v1/validator/duties/sync/5", r#"["6"]"#),
        (
            200,
            format!(
                r#"{{"execution_optimistic":true,"data":[{{"pubkey":"0x{key}","validator_index":"6","validator_sync_committee_indices":["1","30"]}}]}}"#
            )
        )
    );
    assert_eq!(
        node.serving.asked,
        [
            "votes 3 [9, 8]",
            "votes 3 []",
            "votes 3 [9, 8, 10]",
            "blocks 4 v1",
            "blocks 4 v2",
            "sync 5 [6]"
        ]
    );
    assert_eq!(
        post(&mut node, "/eth/v1/validator/liveness/6", r#"["6","7"]"#),
        (
            200,
            r#"{"data":[{"index":"6","is_live":false},{"index":"7","is_live":true}]}"#.to_string()
        )
    );

    for (body, message) in [
        ("", "the body is no JSON at byte 0"),
        (r#"["1""#, "the body is no JSON at byte 4"),
        ("{}", "the body is no list"),
        ("[1]", "the body[0] can't be read"),
        (r#"["1","-1"]"#, "the body[1] can't be read"),
    ] {
        assert_eq!(post(&mut node, path, body), error(400, message));
    }
    let far = "18446744073709551616";
    for path in ["duties/attester", "duties/sync", "liveness"] {
        let path = format!("/eth/v1/validator/{path}/{far}");
        let message = format!("Invalid epoch: {far}");
        assert_eq!(post(&mut node, &path, "[]"), error(400, &message));
    }
    assert_eq!(
        get(&mut node, "/eth/v1/validator/duties/proposer/-1"),
        error(400, "Invalid epoch: -1")
    );
}

#[test]
fn refusals() {
    let mut node = small(Fork::Fulu);
    for (refusal, status, message) in [
        (Refusal::Bad("no \"a\"".to_string()), 400, r#"no \"a\""#),
        (Refusal::Unknown("b".to_string()), 404, "b"),
        (Refusal::Failed("c".to_string()), 500, "c"),
        (Refusal::Missing, 501, "this node doesn't do that"),
        (
            Refusal::Behind,
            503,
            "Beacon node is currently syncing and not serving request on that endpoint",
        ),
    ] {
        node.serving.refusal = Some(refusal);
        let wanted = error(status, message);
        let zeros = "00".repeat(32);
        for path in [
            "/eth/v1/validator/duties/proposer/4".to_string(),
            "/eth/v1/validator/attestation_data?slot=1".to_string(),
            format!(
                "/eth/v2/validator/aggregate_attestation?attestation_data_root=0x{zeros}&slot=1&committee_index=0"
            ),
            format!(
                "/eth/v1/validator/sync_committee_contribution?beacon_block_root=0x{zeros}&slot=1&subcommittee_index=0"
            ),
            format!(
                "/eth/v3/validator/blocks/9?randao_reveal=0x{}",
                "00".repeat(96)
            ),
        ] {
            assert_eq!(get(&mut node, &path), wanted, "{path}");
        }
        for path in [
            "/eth/v1/validator/duties/attester/1",
            "/eth/v1/validator/duties/sync/1",
            "/eth/v1/validator/liveness/1",
            "/eth/v1/validator/beacon_committee_subscriptions",
            "/eth/v1/validator/sync_committee_subscriptions",
            "/eth/v1/validator/prepare_beacon_proposer",
        ] {
            assert_eq!(post(&mut node, path, "[]"), wanted, "{path}");
        }
        let text = String::from_utf8(to_json(&node.spec, &exit())).unwrap();
        let path = "/eth/v1/beacon/pool/voluntary_exits";
        assert_eq!(post(&mut node, path, &text), wanted);
        let body = contents_as_ssz(&node.spec, &signed_contents(&node.spec));
        let path = "/eth/v2/beacon/blocks";
        assert_eq!(post_versioned(&mut node, path, SSZ, &body), wanted);
    }
}

#[test]
fn what_to_sign() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let path = "/eth/v1/validator/attestation_data?slot=9&committee_index=2";
    let (status, _, body) = get_as(&mut node, path, SSZ);
    let read = AttestationData::read(&s, &body).unwrap();
    assert_eq!(
        (status, read.slot, read.beacon_block_root),
        (200, 9, [5; 32])
    );
    let text = String::from_utf8(to_json(&s, &read)).unwrap();
    assert_eq!(
        get(&mut node, "/eth/v1/validator/attestation_data?slot=9"),
        (200, format!(r#"{{"data":{text}}}"#))
    );

    let root = "11".repeat(32);
    let path = format!(
        "/eth/v2/validator/aggregate_attestation?attestation_data_root=0x{root}&slot=9&committee_index=3"
    );
    let text = String::from_utf8(to_json(&s, &attestation(&s))).unwrap();
    let (status, head, body) = get_as(&mut node, &path, JSON);
    assert!(status == 200 && head.contains("Eth-Consensus-Version: fulu\r\n"));
    assert_eq!(
        String::from_utf8(body).unwrap(),
        format!(r#"{{"version":"fulu","data":{text}}}"#)
    );
    let (_, head, body) = get_as(&mut node, &path, SSZ);
    assert!(head.contains("Eth-Consensus-Version: fulu\r\n") && head.contains(SSZ));
    assert_eq!(body, encode(&s, &attestation(&s)));

    let path = format!(
        "/eth/v1/validator/sync_committee_contribution?slot=9&subcommittee_index=3&beacon_block_root=0x{root}"
    );
    let text = to_json(&s, &contribution(&s).message.contribution);
    let text = String::from_utf8(text).unwrap();
    assert_eq!(
        get(&mut node, &path),
        (200, format!(r#"{{"data":{text}}}"#))
    );
    assert_eq!(get_as(&mut node, &path, SSZ).0, 406);
    assert_eq!(
        node.serving.asked,
        [
            "data 9 2",
            "data 9 0",
            "aggregate 17 9 3",
            "aggregate 17 9 3",
            "contribution 9 3 17"
        ]
    );

    for (path, message) in [
        ("v1/validator/attestation_data", "slot is missing"),
        ("v1/validator/attestation_data?slot=a", "Invalid slot: a"),
        (
            "v1/validator/attestation_data?slot=1&committee_index=",
            "Invalid committee_index: ",
        ),
        (
            "v2/validator/aggregate_attestation?slot=1&committee_index=1",
            "attestation_data_root is missing",
        ),
        (
            "v2/validator/aggregate_attestation?slot=1&attestation_data_root=0x11",
            "Invalid attestation_data_root: 0x11",
        ),
        (
            "v1/validator/sync_committee_contribution?slot=1",
            "subcommittee_index is missing",
        ),
        (
            "v1/validator/sync_committee_contribution?slot=1&subcommittee_index=1",
            "beacon_block_root is missing",
        ),
    ] {
        let path = format!("/eth/{path}");
        assert_eq!(get(&mut node, &path), error(400, message), "{path}");
    }
}

#[test]
fn new_blocks() {
    let randao = format!("0x{}", "0f".repeat(96));
    for fork in types::FORKS {
        let mut node = small(fork);
        if fork >= Fork::Gloas {
            let path = format!("/eth/v3/validator/blocks/9?randao_reveal={randao}");
            let message = "blocks since Gloas are made with version 4";
            assert_eq!(get(&mut node, &path), error(400, message));
            continue;
        }
        let s = node.spec.clone();
        let contents = signed_contents(&s);
        let block = contents.signed.message.clone();
        let graffiti = "0c".repeat(32);
        let path = format!(
            "/eth/v3/validator/blocks/9?randao_reveal={randao}&graffiti=0x{graffiti}&builder_boost_factor=0"
        );
        let (status, head, body) = get_as(&mut node, &path, SSZ);
        let ssz = body.clone();
        assert_eq!(status, 200);
        for field in [
            format!("Eth-Consensus-Version: {}", fork.name()),
            "Eth-Execution-Payload-Blinded: false".to_string(),
            "Eth-Execution-Payload-Value: 256".to_string(),
            "Eth-Consensus-Block-Value: 0".to_string(),
        ] {
            assert!(head.lines().any(|line| line == field), "{head}");
        }
        if has_blobs(&s) {
            // The same as is published, but for the signature.
            let signed = contents_as_ssz(&s, &contents);
            let mut wanted = Vec::new();
            for at in [0, 4, 8] {
                let place = u32::from_le_bytes(signed[at..at + 4].try_into().unwrap());
                let place = if at == 0 { place } else { place - 100 };
                wanted.extend_from_slice(&place.to_le_bytes());
            }
            wanted.extend_from_slice(&signed[112..]);
            assert!(body == wanted);
        } else {
            assert!(body == encode(&s, &block));
        }

        let path = format!("/eth/v3/validator/blocks/9?randao_reveal={randao}");
        let (status, head, body) = get_as(&mut node, &path, JSON);
        assert!(status == 200 && head.contains("Eth-Execution-Payload-Value: 256\r\n"));
        let body = json::parse(&body).unwrap();
        assert_eq!(body.members().len(), 5);
        assert_eq!(body.get("version").unwrap().text(), Some(fork.name()));
        assert!(!body.get("execution_payload_blinded").unwrap().is_true());
        let text = |name: &str| body.get(name).unwrap().text().unwrap();
        assert_eq!(text("execution_payload_value"), "256");
        assert_eq!(text("consensus_block_value"), "0");
        let data = body.get("data").unwrap();
        if has_blobs(&s) {
            let read = BlockContents::from_json(&s, data).unwrap();
            assert!(read.block == block && read.kzg_proofs.to_vec() == contents.proofs);
            assert_eq!(read.blobs.len(), 1);
        } else {
            assert!(BeaconBlock::from_json(&s, data).unwrap() == block);
        }
        // What a validator client makes of the JSON, as middleware gives only that.
        assert!(crate::new_block_in_ssz(&s, data, false).unwrap() == ssz);
        assert_eq!(
            node.serving.asked,
            ["new block 9 15 12 0 0", "new block 9 15 0 100 0"]
        );
    }

    let mut node = small(Fork::Fulu);
    let path = "/eth/v3/validator/blocks";
    let infinity = format!("0xc0{}", "00".repeat(95));
    for (path, message) in [
        (
            format!("{path}/a?randao_reveal={randao}"),
            "Invalid slot: a",
        ),
        (format!("{path}/9"), "randao_reveal is missing"),
        (
            format!("{path}/9?randao_reveal=0x00"),
            "Invalid randao_reveal",
        ),
        (
            format!("{path}/9?randao_reveal={infinity}"),
            "randao_reveal is no signature, and skip_randao_verification isn't set",
        ),
        (
            format!("{path}/9?randao_reveal={randao}&skip_randao_verification"),
            "With skip_randao_verification, randao_reveal has to be the point at infinity",
        ),
        (
            format!("{path}/9?randao_reveal={randao}&graffiti=0x"),
            "Invalid graffiti: 0x",
        ),
        (
            format!("{path}/9?randao_reveal={randao}&builder_boost_factor=-1"),
            "Invalid builder_boost_factor: -1",
        ),
    ] {
        assert_eq!(get(&mut node, &path), error(400, message));
    }
    assert!(node.serving.asked.is_empty());
    for flag in ["skip_randao_verification", "skip_randao_verification="] {
        let path = format!("{path}/9?randao_reveal={infinity}&{flag}");
        let _ = get(&mut node, &path);
        assert_eq!(node.serving.asked.len(), 1, "{path}");
        node.serving.asked.clear();
    }
}

#[test]
fn blocks_to_publish() {
    for fork in types::FORKS {
        let mut node = small(fork);
        let s = node.spec.clone();
        let contents = signed_contents(&s);
        let ssz = contents_as_ssz(&s, &contents);
        let text = contents_as_json(&s, &contents);
        let second = "/eth/v2/beacon/blocks?broadcast_validation=consensus";
        assert_eq!(post_versioned(&mut node, second, SSZ, &ssz), empty(200));
        assert_eq!(post_versioned(&mut node, second, JSON, &text), empty(200));
        // Without the header.
        let first = "/eth/v1/beacon/blocks";
        for (form, body) in [(SSZ, &ssz), (JSON, &text)] {
            let field = format!("Content-Type: {form}\r\n");
            assert_eq!(post_as(&mut node, first, &field, body), empty(200));
            let message = "the header Eth-Consensus-Version is missing";
            let found = post_as(&mut node, second, &field, body);
            assert_eq!(found, error(400, message));
        }
        node.serving.is_useless = true;
        assert_eq!(post_versioned(&mut node, first, SSZ, &ssz), empty(202));
        assert_eq!(node.serving.blocks.len(), 5);
        let (strict, plain) = (Level::Consensus, Level::Gossip);
        assert_eq!(node.serving.levels, [strict, strict, plain, plain, plain]);
        for taken in &node.serving.blocks {
            assert!(*taken == contents, "{}", fork.name());
        }
        // Too short, too long and mixed up.
        for bad in [&ssz[..ssz.len() - 1], &ssz[..90], &[], &text] {
            assert_eq!(post_versioned(&mut node, second, SSZ, bad).0, 400);
        }
        // In Bellatrix, a transaction comes last, which may as well be longer.
        if fork != Fork::Bellatrix {
            let long = [ssz.as_slice(), &[0]].concat();
            assert_eq!(post_versioned(&mut node, second, SSZ, &long).0, 400);
        }
        assert_eq!(post_versioned(&mut node, second, JSON, &ssz).0, 400);
        assert_eq!(node.serving.blocks.len(), 5);
    }

    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let path = "/eth/v2/beacon/blocks";
    let ssz = contents_as_ssz(&s, &signed_contents(&s));
    let mut with = |fields: &str, body: &[u8]| post_as(&mut node, path, fields, body);
    let form = format!("Content-Type: {SSZ}\r\n");
    assert_eq!(
        with(&format!("{form}Eth-Consensus-Version: electra\r\n"), &ssz),
        error(
            400,
            "the block's slot is in fulu, not in the fork of the header"
        )
    );
    assert_eq!(
        with(&format!("{form}Eth-Consensus-Version: Fulu\r\n"), &ssz),
        empty(200)
    );
    assert_eq!(
        with(&format!("{form}Eth-Consensus-Version: osaka\r\n"), &ssz),
        error(400, "the header Eth-Consensus-Version names no fork")
    );
    let form = format!("Content-Type: {JSON}\r\nEth-Consensus-Version: fulu\r\n");
    assert_eq!(
        with(&form, b"{}"),
        error(400, "the body is no signed block")
    );
    // Blobs have to come along.
    let bare = to_json(&s, &signed_block(&s));
    let message = "the body.signed_block can't be read";
    assert_eq!(with(&form, &bare), error(400, message));
    let path = "/eth/v2/beacon/blocks?broadcast_validation=none";
    assert_eq!(
        post_versioned(&mut node, path, SSZ, &ssz),
        error(400, "Invalid broadcast validation: none")
    );
    node.serving.levels.clear();
    for level in ["gossip", "consensus", "consensus_and_equivocation"] {
        let path = format!("/eth/v2/beacon/blocks?broadcast_validation={level}");
        assert_eq!(post_versioned(&mut node, &path, SSZ, &ssz), empty(200));
    }
    let strictest = Level::ConsensusAndEquivocation;
    let all = [Level::Gossip, Level::Consensus, strictest];
    assert_eq!(node.serving.levels, all);
}

#[test]
fn things_to_hand_in() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let votes = vec![vote(1), vote(2)];
    let aggregates = vec![aggregate(&s)];
    let (votes_ssz, aggregates_ssz) = (
        encode(&s, &votes[0])
            .into_iter()
            .chain(encode(&s, &votes[1]))
            .collect::<Vec<_>>(),
        [4u32.to_le_bytes().to_vec(), encode(&s, &aggregates[0])].concat(),
    );
    let mut wanted = Vec::new();
    for _ in 0..2 {
        wanted.extend(votes.iter().cloned().map(Handed::Vote));
    }
    for _ in 0..2 {
        wanted.extend(aggregates.iter().cloned().map(Handed::Aggregate));
    }
    wanted.push(Handed::SyncMessage(sync_message(1)));
    wanted.push(Handed::SyncMessage(sync_message(2)));
    wanted.push(Handed::Contribution(contribution(&s)));
    wanted.push(Handed::Exit(exit()));

    let path = "/eth/v2/beacon/pool/attestations";
    let text = list(&s, votes);
    let found = post_versioned(&mut node, path, JSON, text.as_bytes());
    assert_eq!(found, empty(200));
    assert_eq!(post_versioned(&mut node, path, SSZ, &votes_ssz), empty(200));
    assert_eq!(post_versioned(&mut node, path, SSZ, &votes_ssz[1..]).0, 400);
    assert_eq!(post_versioned(&mut node, path, JSON, b"[]"), empty(200));
    let missing = error(400, "the header Eth-Consensus-Version is missing");
    assert_eq!(post(&mut node, path, &text), missing);
    let old = format!("Content-Type: {JSON}\r\nEth-Consensus-Version: deneb\r\n");
    assert_eq!(post_as(&mut node, path, &old, b"[]").0, 400);

    let path = "/eth/v2/validator/aggregate_and_proofs";
    let text = list(&s, aggregates);
    let found = post_versioned(&mut node, path, JSON, text.as_bytes());
    assert_eq!(found, empty(200));
    let found = post_versioned(&mut node, path, SSZ, &aggregates_ssz);
    assert_eq!(found, empty(200));
    assert_eq!(post(&mut node, path, &text), missing);

    let path = "/eth/v1/beacon/pool/sync_committees";
    let text = list(&s, vec![sync_message(1), sync_message(2)]);
    assert_eq!(post(&mut node, path, &text), empty(200));
    let path = "/eth/v1/validator/contribution_and_proofs";
    let text = list(&s, vec![contribution(&s)]);
    assert_eq!(post(&mut node, path, &text), empty(200));
    let path = "/eth/v1/beacon/pool/voluntary_exits";
    let text = String::from_utf8(to_json(&s, &exit())).unwrap();
    assert_eq!(post(&mut node, path, &text), empty(200));
    let message = "the body.message can't be read";
    assert_eq!(post(&mut node, path, "[]"), error(400, message));
    assert!(node.serving.handed == wanted);
}

#[test]
fn some_things_fail() {
    let path = "/eth/v1/beacon/pool/sync_committees";
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let four = (1..5).map(sync_message).collect::<Vec<_>>();
    // One that can't be read doesn't stop the others either.
    let text = list(&s, four).replacen("\"validator_index\":\"3\"", "\"validator_index\":3", 1);
    let failures = |code: u16, reason: &str| {
        let body = format!(
            r#"{{"code":{code},"message":"some failures","failures":[{{"index":1,"message":"{reason}"}},{{"index":2,"message":"it can't be read: validator_index is wrong or missing"}}]}}"#
        );
        (code, body)
    };
    node.serving.only = vec![1];
    node.serving.refusal = Some(Refusal::Bad("too old".to_string()));
    assert_eq!(post(&mut node, path, &text), failures(400, "too old"));
    assert_eq!(node.serving.handed.len(), 2);
    node.serving.asked.clear();
    node.serving.refusal = Some(Refusal::Unknown("no such block".to_string()));
    assert_eq!(post(&mut node, path, &text), failures(400, "no such block"));
    node.serving.asked.clear();
    node.serving.refusal = Some(Refusal::Failed("full".to_string()));
    assert_eq!(post(&mut node, path, &text), failures(500, "full"));
    // The rest isn't tried.
    node.serving.asked.clear();
    node.serving.refusal = Some(Refusal::Behind);
    assert_eq!(post(&mut node, path, &text).0, 503);
    assert_eq!(node.serving.asked.len(), 2);
    node.serving.asked.clear();
    node.serving.refusal = Some(Refusal::Missing);
    assert_eq!(post(&mut node, path, &text).0, 501);
}

#[test]
fn wishes() {
    let mut node = small(Fork::Fulu);
    let path = "/eth/v1/validator/beacon_committee_subscriptions";
    let entry = r#"{"validator_index":"1","committee_index":"2","committees_at_slot":"3","slot":"4","is_aggregator":true}"#;
    let body = format!("[{entry},{}]", entry.replace("true", "false"));
    assert_eq!(post(&mut node, path, &body), empty(200));
    let wish = CommitteeWish {
        validator_index: 1,
        committee_index: 2,
        committees_at_slot: 3,
        slot: 4,
        is_aggregator: true,
    };
    let other = CommitteeWish {
        is_aggregator: false,
        ..wish
    };
    for bad in [
        body.replace("true", "1"),
        body.replace("slot\":\"4", "slot\":\"x"),
    ] {
        assert_eq!(
            post(&mut node, path, &bad),
            error(400, "the body[0] can't be read")
        );
    }

    let path = "/eth/v1/validator/sync_committee_subscriptions";
    let body = r#"[{"validator_index":"1","sync_committee_indices":["0","31"],"until_epoch":"9"}]"#;
    assert_eq!(post(&mut node, path, body), empty(200));
    let sync = SyncWish {
        validator_index: 1,
        positions: vec![0, 31],
        until_epoch: 9,
    };
    assert_eq!(post(&mut node, path, &body.replace("\"31\"", "31")).0, 400);

    let path = "/eth/v1/validator/prepare_beacon_proposer";
    let address = "ab".repeat(20);
    let body = format!(r#"[{{"validator_index":"1","fee_recipient":"0x{address}"}}]"#);
    assert_eq!(post(&mut node, path, &body), empty(200));
    let recipients = [(1u64, [0xab; 20])];
    assert_eq!(post(&mut node, path, &body.replace("abab", "ab")).0, 400);
    assert_eq!(
        node.serving.asked,
        [
            format!("{:?}", [wish, other]),
            format!("{:?}", [sync]),
            format!("{recipients:?}")
        ]
    );

    let path = "/eth/v1/validator/register_validator";
    let message = "registration 0 can't be read: message is wrong or missing";
    assert_eq!(post(&mut node, path, "[{}]"), error(400, message));
    let form = format!("Content-Type: {SSZ}\r\n");
    assert_eq!(post_as(&mut node, path, &form, &[1; 180]), empty(200));
    assert_eq!(post_as(&mut node, path, &form, &[1; 181]).0, 400);
    let s = node.spec.clone();
    let mut registration = SignedValidatorRegistration::zero(&s);
    registration.message.gas_limit = 36_000_000;
    registration.message.timestamp = 5;
    registration.message.fee_recipient = [0xab; 20];
    let text = list(&s, vec![registration, registration]);
    assert_eq!(post(&mut node, path, &text), empty(200));
    assert_eq!(post(&mut node, path, "[]"), empty(200));
    assert_eq!(node.serving.registrations.len(), 3);
    assert!(
        node.serving.registrations[0] == SignedValidatorRegistration::read(&s, &[1; 180]).unwrap()
    );
    assert!(node.serving.registrations[1..] == [registration, registration]);
}

#[test]
fn blinded_blocks() {
    let randao = format!("0x{}", "0f".repeat(96));
    for fork in types::FORKS {
        if fork >= Fork::Gloas {
            continue;
        }
        let mut node = small(fork);
        let s = node.spec.clone();
        let most = u64::MAX;
        let path = format!(
            "/eth/v3/validator/blocks/9?randao_reveal={randao}&builder_boost_factor={most}"
        );
        let (status, head, body) = get_as(&mut node, &path, SSZ);
        assert_eq!(status, 200);
        let is_blinded = fork >= Fork::Bellatrix;
        let field = format!("Eth-Execution-Payload-Blinded: {is_blinded}");
        assert!(head.lines().any(|line| line == field), "{head}");
        if is_blinded {
            let blinded = BlindedBeaconBlock::read(&s, &body).unwrap();
            assert!(blinded.slot == 9 && blinded.body.execution_payload_header.gas_limit == 7);
            let (status, _, body) = get_as(&mut node, &path, JSON);
            assert_eq!(status, 200);
            let body = json::parse(&body).unwrap();
            assert!(body.get("execution_payload_blinded").unwrap().is_true());
            let data = body.get("data").unwrap();
            assert!(BlindedBeaconBlock::from_json(&s, data).unwrap() == blinded);

            // Signed, it comes back to be published.
            let signed = SignedBlindedBeaconBlock {
                message: blinded,
                signature: Signature::zero(&s),
            };
            let ssz = encode(&s, &signed);
            let text = to_json(&s, &signed);
            let second = "/eth/v2/beacon/blinded_blocks";
            assert_eq!(post_versioned(&mut node, second, SSZ, &ssz), empty(200));
            assert_eq!(post_versioned(&mut node, second, JSON, &text), empty(200));
            let first = "/eth/v1/beacon/blinded_blocks";
            let field = format!("Content-Type: {SSZ}\r\n");
            assert_eq!(post_as(&mut node, first, &field, &ssz), empty(200));
            let message = "the header Eth-Consensus-Version is missing";
            assert_eq!(
                post_as(&mut node, second, &field, &ssz),
                error(400, message)
            );
            node.serving.is_useless = true;
            assert_eq!(post_versioned(&mut node, first, SSZ, &ssz), empty(202));
            assert_eq!(post_versioned(&mut node, second, SSZ, &ssz[..90]).0, 400);
            assert_eq!(node.serving.blinded.len(), 4);
            for taken in &node.serving.blinded {
                assert!(taken.fork == fork && taken.signed == signed);
            }
        } else {
            // Before Bellatrix there are no payloads to blind.
            assert!(BeaconBlock::read(&s, &body).unwrap() == signed_block(&s).message);
        }
    }
    // The header has to name the fork of the block's slot.
    let path = "/eth/v2/beacon/blinded_blocks";
    let mut node = small(Fork::Fulu);
    let ssz = encode(&node.spec, &SignedBlindedBeaconBlock::zero(&node.spec));
    let message = "the block's slot is in fulu, not in the fork of the header";
    let field = format!("Content-Type: {SSZ}\r\nEth-Consensus-Version: electra\r\n");
    assert_eq!(post_as(&mut node, path, &field, &ssz), error(400, message));
    // Since Gloas, builders bid on gossip instead.
    let mut node = small(Fork::Gloas);
    assert_eq!(post_versioned(&mut node, path, SSZ, &ssz).0, 400);
    assert!(node.serving.blinded.is_empty());
}

#[test]
fn methods_and_types() {
    let mut node = small(Fork::Fulu);
    let both = "/eth/v1/beacon/states/head/validators";
    let only_get = "/eth/v2/beacon/blocks/head";
    let only_post = "/eth/v2/beacon/blocks";
    for (method, path, allowed) in [
        ("GET", only_post, "POST"),
        ("PUT", only_post, "POST"),
        ("POST", only_get, "GET, HEAD"),
        ("PUT", both, "GET, HEAD, POST"),
    ] {
        let request = format!("{method} {path} HTTP/1.1\r\nHost: a\r\n\r\n");
        let (status, head, _) = split(&exchange(&mut node, request.as_bytes()).0);
        assert_eq!(status, 405);
        assert!(head.lines().any(|line| line == format!("Allow: {allowed}")));
    }
    let wrong = error(415, "Cannot read the supplied content type.");
    // Web pages can send these without asking.
    for form in [
        "",
        "Content-Type:\r\n",
        "Content-Type: text/plain\r\n",
        "Content-Type: application/x-www-form-urlencoded\r\n",
        "Content-Type: application/octet-stream\r\n",
    ] {
        let path = "/eth/v1/validator/prepare_beacon_proposer";
        assert_eq!(post_as(&mut node, path, form, b"[]"), wrong);
    }
    let form = "Content-Type: application/json\r\nAccept: text/html\r\n";
    let path = "/eth/v1/validator/duties/attester/1";
    assert_eq!(post_as(&mut node, path, form, b"[]").0, 406);
    // An answer without data suits everyone.
    let path = "/eth/v1/validator/prepare_beacon_proposer";
    assert_eq!(post_as(&mut node, path, form, b"[]"), empty(200));
}

#[test]
fn roots_and_forks() {
    let mut node = small(Fork::Fulu);
    let root = "01".repeat(32);
    for (id, is_final) in [("head", false), ("finalized", true)] {
        assert_eq!(
            get(&mut node, &format!("/eth/v1/beacon/blocks/{id}/root")),
            (
                200,
                format!(
                    r#"{{"execution_optimistic":false,"finalized":{is_final},"data":{{"root":"0x{root}"}}}}"#
                )
            )
        );
    }
    assert_eq!(get(&mut node, "/eth/v1/beacon/blocks/9/root").0, 404);
    assert_eq!(
        get(&mut node, "/eth/v1/beacon/blocks/justified/root").0,
        400
    );
    node.state.fork.current_version = [6, 0, 0, 1];
    node.state.fork.epoch = 7;
    assert_eq!(
        get(&mut node, "/eth/v1/beacon/states/head/fork"),
        (
            200,
            r#"{"execution_optimistic":true,"finalized":false,"data":{"previous_version":"0x00000000","current_version":"0x06000001","epoch":"7"}}"#.to_string()
        )
    );
    assert_eq!(get(&mut node, "/eth/v1/beacon/states/1/fork").0, 404);
    assert_eq!(get(&mut node, "/eth/v1/beacon/states/a/fork").0, 400);
}

/// A state in epoch 1 with one validator of each kind, and many more.
pub fn crowded() -> Small {
    let mut node = small(Fork::Fulu);
    let far = FAR_FUTURE;
    // Eligible, active, out and withdrawable, slashed, and with a balance.
    let kinds = [
        (far, far, far, far, false, 0),
        (1, 2, far, far, false, 32),
        (0, 1, far, far, false, 32),
        (0, 0, 2, 9, false, 32),
        (0, 0, 2, 9, true, 31),
        (0, 0, 1, 2, false, 32),
        (0, 0, 1, 2, true, 31),
        (0, 0, 0, 1, true, 1),
        (0, 0, 0, 1, false, 0),
    ];
    let mut validators = Vec::new();
    let mut balances = Vec::new();
    for at in 0..100u8 {
        let kind = kinds.get(at as usize).unwrap_or(&kinds[2]);
        let mut pubkey: Pubkey = [0; 48];
        // Not in the order of the places.
        pubkey[0] = at.wrapping_mul(77);
        validators.push(Validator {
            pubkey,
            withdrawal_credentials: [1; 32],
            effective_balance: 32,
            activation_eligibility_epoch: kind.0,
            activation_epoch: kind.1,
            exit_epoch: kind.2,
            withdrawable_epoch: kind.3,
            aside: Aside::new(&Extra {
                slashed: kind.4,
                ..Aside::default().get()
            }),
        });
        balances.push(kind.5);
    }
    node.state.validators.replace(validators);
    node.state.balances.replace(balances);
    node
}

/// The indices and statuses in an answer.
fn found(answer: (u16, String)) -> Vec<(u64, String)> {
    assert_eq!(answer.0, 200, "{}", answer.1);
    let body = json::parse(answer.1.as_bytes()).unwrap();
    let mut found = Vec::new();
    for entry in body.get("data").unwrap().items() {
        let text = |name: &str| entry.get(name).unwrap().text().unwrap().to_string();
        found.push((text("index").parse().unwrap(), text("status")));
    }
    found
}

#[test]
fn validators() {
    let mut node = crowded();
    let path = "/eth/v1/beacon/states/head/validators";
    let all = found(get(&mut node, path));
    assert_eq!(all.len(), 100);
    let names = [
        "pending_initialized",
        "pending_queued",
        "active_ongoing",
        "active_exiting",
        "active_slashed",
        "exited_unslashed",
        "exited_slashed",
        "withdrawal_possible",
        "withdrawal_done",
    ];
    for (at, name) in names.iter().enumerate() {
        assert_eq!(all[at], (at as u64, name.to_string()));
    }
    let indices = |answer: (u16, String)| {
        let found = found(answer);
        found
            .into_iter()
            .map(|(index, _)| index)
            .collect::<Vec<_>>()
    };
    let key = |at: u8| format!("0x{:02x}{}", at.wrapping_mul(77), "00".repeat(47));
    let get_some = |node: &mut Small, query: &str| indices(get(node, &format!("{path}?{query}")));
    assert_eq!(get_some(&mut node, "status=pending"), [0, 1]);
    assert_eq!(
        get_some(&mut node, "status=withdrawal,active_slashed&status=exited"),
        [4, 5, 6, 7, 8]
    );
    assert_eq!(get_some(&mut node, "status=active").len(), 94);
    // Each only once, and nothing of those that nobody knows.
    let query = format!("id=99,3,{},100&id={}&id=3", key(98), key(3));
    assert_eq!(get_some(&mut node, &query), [3, 98, 99]);
    let query = format!("{query}&status=active_exiting");
    assert_eq!(get_some(&mut node, &query), [3]);
    for (query, message) in [
        ("id=", "Invalid validator ID: "),
        ("id=-1", "Invalid validator ID: -1"),
        ("id=0x12", "Invalid validator ID: 0x12"),
        ("status=done", "Invalid validator status: done"),
    ] {
        assert_eq!(
            get(&mut node, &format!("{path}?{query}")),
            error(400, message)
        );
    }

    let body = format!(
        r#"{{"ids":["{}","2"],"statuses":["active_ongoing","withdrawal_done"]}}"#,
        key(8)
    );
    assert_eq!(indices(post(&mut node, path, &body)), [2, 8]);
    // Every list of keys, however long, finds just those that are in it.
    for count in 1..=100u8 {
        let keys = (0..count).map(key).collect::<Vec<_>>();
        let body = format!(r#"{{"ids":["{}"]}}"#, keys.join("\",\""));
        let wanted = (0..count as u64).collect::<Vec<_>>();
        assert_eq!(indices(post(&mut node, path, &body)), wanted);
    }
    for body in ["{}", r#"{"ids":null,"statuses":[]}"#] {
        assert_eq!(indices(post(&mut node, path, body)).len(), 100);
    }
    for (body, message) in [
        ("[]", "the body is no object"),
        (r#"{"ids":"1"}"#, "ids is no list"),
        (r#"{"ids":[1]}"#, "ids has something else than texts"),
        (r#"{"ids":["a"]}"#, "Invalid validator ID: a"),
        (r#"{"statuses":["a"]}"#, "Invalid validator status: a"),
    ] {
        assert_eq!(post(&mut node, path, body), error(400, message));
    }
    let path = "/eth/v1/beacon/states/1/validators";
    assert_eq!(post(&mut node, path, "{}"), error(404, "State not found"));
}

#[test]
fn one_validator() {
    let mut node = crowded();
    let path = "/eth/v1/beacon/states/head/validators";
    let creds = "01".repeat(32);
    let key = format!("{:02x}{}", 4 * 77 % 256, "00".repeat(47));
    let wanted = format!(
        r#"{{"execution_optimistic":true,"finalized":false,"data":{{"index":"4","balance":"31","status":"active_slashed","validator":{{"pubkey":"0x{key}","withdrawal_credentials":"0x{creds}","effective_balance":"32","slashed":true,"activation_eligibility_epoch":"0","activation_epoch":"0","exit_epoch":"2","withdrawable_epoch":"9"}}}}}}"#
    );
    assert_eq!(get(&mut node, &format!("{path}/4")), (200, wanted.clone()));
    assert_eq!(get(&mut node, &format!("{path}/0x{key}")), (200, wanted));
    let none = error(404, "Validator not found");
    assert_eq!(get(&mut node, &format!("{path}/100")), none);
    let unknown = "ff".repeat(48);
    assert_eq!(get(&mut node, &format!("{path}/0x{unknown}")), none);
    assert_eq!(
        get(&mut node, &format!("{path}/0xff")),
        error(400, "Invalid validator ID: 0xff")
    );
}

/// Takes all that is to be sent, which answers the next request.
fn drain(node: &mut Small, connection: &mut Connection, out: &mut Vec<u8>) {
    connection.serve(node);
    while !connection.to_send().is_empty() {
        let count = connection.to_send().len();
        out.extend_from_slice(connection.to_send());
        connection.sent(count);
        connection.serve(node);
    }
}

/// Sends bytes in pieces, and gives all that comes back.
fn in_pieces(node: &mut Small, bytes: &[u8], size: usize) -> Vec<u8> {
    let mut connection = Connection::new();
    let mut out = Vec::new();
    for piece in bytes.chunks(size) {
        assert!(connection.wants_input());
        connection.receive(piece);
        drain(node, &mut connection, &mut out);
    }
    assert!(!connection.is_over());
    out
}

#[test]
fn a_body_in_pieces() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let mut contents = signed_contents(&s);
    contents.blobs = vec![vec![7; 131_072]; 21];
    let ssz = contents_as_ssz(&s, &contents);
    let fields = format!("Content-Type: {SSZ}\r\nEth-Consensus-Version: fulu\r\n");
    let request = posted("/eth/v2/beacon/blocks", &fields, &ssz);
    // The next request comes right after it.
    let next = b"GET /eth/v1/node/version HTTP/1.1\r\nHost: a\r\n\r\n";
    let both = [request.as_slice(), next].concat();
    for size in [1000, 65_536, both.len()] {
        let out = String::from_utf8(in_pieces(&mut node, &both, size)).unwrap();
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2, "{size}");
        assert!(out.ends_with("}}"));
    }
    assert_eq!(node.serving.blocks.len(), 3);
    for taken in &node.serving.blocks {
        assert!(*taken == contents);
    }
    // Byte by byte, with a small body.
    let fields = "Content-Type: application/json\r\n";
    let request = posted("/eth/v1/validator/liveness/1", fields, b"[\"1\"]");
    let out = in_pieces(&mut node, &request, 1);
    assert!(out == exchange(&mut node, &request).0);
}

/// A body in chunks, as proxies pass a body on while it comes.
fn in_chunks(path: &str, fields: &str, body: &[u8], size: usize) -> Vec<u8> {
    let head =
        format!("POST {path} HTTP/1.1\r\nHost: a\r\n{fields}Transfer-Encoding: chunked\r\n\r\n");
    let mut bytes = head.into_bytes();
    for (at, chunk) in body.chunks(size).enumerate() {
        // Extensions mean nothing.
        let extension = if at == 1 { ";a=b" } else { "" };
        bytes.extend_from_slice(format!("{:X}{extension}\r\n", chunk.len()).as_bytes());
        bytes.extend_from_slice(chunk);
        bytes.extend_from_slice(b"\r\n");
    }
    bytes.extend_from_slice(b"0\r\nX-Trailer: a\r\n\r\n");
    bytes
}

#[test]
fn bodies_in_chunks() {
    let mut node = small(Fork::Fulu);
    let s = node.spec.clone();
    let mut contents = signed_contents(&s);
    contents.blobs = vec![vec![7; 131_072]; 21];
    let ssz = contents_as_ssz(&s, &contents);
    let fields = format!("Content-Type: {SSZ}\r\nEth-Consensus-Version: fulu\r\n");
    let request = in_chunks("/eth/v2/beacon/blocks", &fields, &ssz, 32 << 10);
    let next = b"GET /eth/v1/node/version HTTP/1.1\r\nHost: a\r\n\r\n";
    let both = [request.as_slice(), next].concat();
    for size in [1000, 65_536, both.len()] {
        let out = String::from_utf8(in_pieces(&mut node, &both, size)).unwrap();
        assert_eq!(out.matches("HTTP/1.1 200 OK").count(), 2, "{size}");
        assert!(out.ends_with("}}"));
    }
    assert_eq!(node.serving.blocks.len(), 3);
    for taken in &node.serving.blocks {
        assert!(*taken == contents);
    }
    // As the middleware of distributed validators sends a subscription: the same answer as
    // with the length, also byte by byte.
    let fields = "Content-Type: application/json\r\n";
    let body = b"[\"1\"]";
    let chunked = in_chunks("/eth/v1/validator/liveness/1", fields, body, 2);
    let plain = posted("/eth/v1/validator/liveness/1", fields, body);
    assert!(in_pieces(&mut node, &chunked, 1) == exchange(&mut node, &plain).0);
    // Who waits is told to go on.
    let announced = format!("{fields}Expect: 100-continue\r\n");
    let chunked = in_chunks("/eth/v1/validator/liveness/1", &announced, body, 2);
    let end = chunked.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let mut connection = Connection::new();
    connection.receive(&chunked[..end]);
    connection.serve(&mut node);
    assert_eq!(connection.to_send(), b"HTTP/1.1 100 Continue\r\n\r\n");
    // Limits count while the chunks come, and nothing after a bad chunk is read.
    let long = in_chunks(
        "/eth/v2/beacon/pool/attestations",
        fields,
        &vec![b' '; (8 << 20) + 1],
        1 << 20,
    );
    let (out, is_over) = exchange(&mut node, &long);
    assert!(out.starts_with(b"HTTP/1.1 413 ") && is_over);
    let mut bad = in_chunks("/eth/v1/validator/liveness/1", fields, body, 2);
    bad.extend_from_slice(next);
    let at = bad.windows(3).position(|w| w == b"2\r\n").unwrap();
    bad[at] = b'3';
    let (out, is_over) = exchange(&mut node, &bad);
    assert!(out.starts_with(b"HTTP/1.1 400 ") && is_over);
    assert_eq!(
        String::from_utf8(out).unwrap().matches("HTTP/1.1").count(),
        1
    );
}

/// What only frames the chunks, such as their extensions, is read once and not kept, however
/// much of it comes.
#[test]
fn chunks_keep_only_their_data() {
    let mut node = small(Fork::Fulu);
    let path = "/eth/v1/validator/liveness/1";
    let fields = "Content-Type: application/json\r\n";
    let head =
        format!("POST {path} HTTP/1.1\r\nHost: a\r\n{fields}Transfer-Encoding: chunked\r\n\r\n");
    let mut connection = Connection::new();
    connection.receive(head.as_bytes());
    connection.serve(&mut node);
    // Chunks of a space each, with an extension of almost 4 KiB.
    let piece = format!("1;{}\r\n \r\n", "a".repeat(4000)).repeat(16);
    for _ in 0..256 {
        assert!(connection.wants_input() && connection.to_send().is_empty());
        connection.receive(piece.as_bytes());
        connection.serve(&mut node);
    }
    // 16 MiB came, for a body of 4 KiB.
    assert!(
        connection.kept() < 16 << 10,
        "{} bytes kept",
        connection.kept()
    );
    connection.receive(b"5\r\n[\"1\"]\r\n0\r\n\r\n");
    connection.serve(&mut node);
    let plain = posted(path, fields, b"[\"1\"]");
    assert!(connection.to_send() == exchange(&mut node, &plain).0);
}

#[test]
fn bodies_that_are_announced() {
    let mut node = small(Fork::Fulu);
    let fields = "Content-Type: application/json\r\nExpect: 100-Continue\r\n";
    let request = posted("/eth/v1/validator/liveness/1", fields, b"[\"1\"]");
    let (head, body) = request.split_at(request.len() - 5);
    let mut connection = Connection::new();
    connection.receive(head);
    connection.serve(&mut node);
    assert_eq!(connection.to_send(), b"HTTP/1.1 100 Continue\r\n\r\n");
    assert!(!connection.wants_input() && !connection.is_over());
    // Part of it is sent.
    connection.sent(7);
    connection.serve(&mut node);
    connection.sent(connection.to_send().len());
    assert!(connection.wants_input() && !connection.is_over());
    connection.serve(&mut node);
    assert!(connection.to_send().is_empty());
    connection.receive(body);
    connection.serve(&mut node);
    assert!(connection.to_send().starts_with(b"HTTP/1.1 200 OK\r\n"));
    // Who doesn't wait gets only the answer, and so does an old client.
    let (out, _) = exchange(&mut node, &request);
    assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
    let old = String::from_utf8(request.clone()).unwrap();
    let old = old.replace("HTTP/1.1", "HTTP/1.0");
    let (out, _) = exchange(&mut node, &old.as_bytes()[..old.len() - 5]);
    assert!(out.is_empty());

    // Limits count before the body comes.
    let status = |path: &str, length: usize| {
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: {length}\r\n\r\n"
        );
        let out = exchange(&mut small(Fork::Fulu), request.as_bytes()).0;
        String::from_utf8(out[9..12].to_vec()).unwrap()
    };
    let blocks = "/eth/v2/beacon/blocks?broadcast_validation=gossip";
    assert_eq!(status(blocks, 32 << 20), "100");
    assert_eq!(status(blocks, (32 << 20) + 1), "413");
    let others = "/eth/v2/beacon/pool/attestations";
    assert_eq!(status(others, 8 << 20), "100");
    assert_eq!(status(others, (8 << 20) + 1), "413");
}

/// What our own validator client sends for a block it has signed can be read here.
#[test]
fn contents_as_containers() {
    let s = small(Fork::Fulu).spec;
    let contents = signed_contents(&s);
    let ssz = contents_as_ssz(&s, &contents);
    let read = SignedBlockContents::read(&s, &ssz).unwrap();
    assert!(encode(&s, &read) == ssz);
    round_trip(&s, &read);
    let Json::Object(members) = json::parse(&to_json(&s, &read)).unwrap() else {
        panic!();
    };
    let names = members.iter().map(|(name, _)| name.as_str());
    let wanted = ["signed_block", "kzg_proofs", "blobs"];
    assert_eq!(names.collect::<Vec<_>>(), wanted);
}

#[test]
fn only_middleware_combines_selection_proofs() {
    let mut node = small(Fork::Fulu);
    let message = "Only the middleware of distributed validators combines selection proofs";
    for path in [
        "/eth/v1/validator/beacon_committee_selections",
        "/eth/v1/validator/sync_committee_selections",
    ] {
        let body = r#"[{"validator_index":"1","slot":"2","selection_proof":"0x00"}]"#;
        assert_eq!(post(&mut node, path, body), error(501, message), "{path}");
        assert_eq!(get(&mut node, path).0, 405, "{path}");
    }
    assert!(node.serving.asked.is_empty());
}
