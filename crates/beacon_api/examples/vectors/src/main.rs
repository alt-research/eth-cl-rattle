// Writes every container of the official consensus tests as JSON, compares it with the
// value that the test says it has, and reads it back:
//
//     vectors FOLDER PRESET/FORK..
//
// FOLDER is `tests` of ethereum/consensus-specs' release.

use beacon_api::{FromJson, ToJson, to_json};
use json::Json;
use std::env;
use std::fs;
use std::process::ExitCode;
use types::*;

/// Compares one case, if the API has its type.
fn run(name: &str, s: &Spec, folder: &str) -> Option<Result<(), String>> {
    Some(match name {
        "AggregationBits" => check::<Bits<shape::AggregationBits>>(s, folder),
        "Attestation" => check::<Attestation>(s, folder),
        "AttestationData" => check::<AttestationData>(s, folder),
        "Attestations" => check::<Seq<Attestation, shape::Attestations>>(s, folder),
        "AttesterSlashing" => check::<AttesterSlashing>(s, folder),
        "AttesterSlashings" => check::<Seq<AttesterSlashing, shape::AttesterSlashings>>(s, folder),
        "AttestingIndices" => check::<Seq<u64, shape::AttestingIndices>>(s, folder),
        "BLSToExecutionChange" => check::<BlsToExecutionChange>(s, folder),
        "BLSToExecutionChanges" => {
            check::<Seq<SignedBlsToExecutionChange, shape::BlsToExecutionChanges>>(s, folder)
        }
        "BeaconBlock" => check::<BeaconBlock>(s, folder),
        "BeaconBlockBody" => check::<BeaconBlockBody>(s, folder),
        "BeaconBlockHeader" => check::<BeaconBlockHeader>(s, folder),
        "BeaconState" => check::<BeaconState>(s, folder),
        "BlobKZGCommitments" => check::<Seq<Pubkey, shape::BlobCommitments>>(s, folder),
        "Builder" => check::<Builder>(s, folder),
        "BuilderDepositRequest" => check::<BuilderDepositRequest>(s, folder),
        "BuilderDepositRequests" => {
            check::<Seq<BuilderDepositRequest, shape::BuilderDepositRequests>>(s, folder)
        }
        "BuilderExitRequest" => check::<BuilderExitRequest>(s, folder),
        "BuilderExitRequests" => {
            check::<Seq<BuilderExitRequest, shape::BuilderExitRequests>>(s, folder)
        }
        "BuilderPQRegistration" => check::<BuilderPqRegistration>(s, folder),
        "BuilderPQRegistrationRequest" => check::<BuilderPqRegistrationRequest>(s, folder),
        "BuilderPQRegistrationRequests" => {
            check::<Seq<BuilderPqRegistrationRequest, shape::BuilderPqRequests>>(s, folder)
        }
        "BuilderPendingPayment" => check::<BuilderPendingPayment>(s, folder),
        "BuilderPendingWithdrawal" => check::<BuilderPendingWithdrawal>(s, folder),
        "CellsBitList" => check::<Bits<shape::Column>>(s, folder),
        "Checkpoint" => check::<Checkpoint>(s, folder),
        "ConsolidationRequest" => check::<ConsolidationRequest>(s, folder),
        "ConsolidationRequests" => {
            check::<Seq<ConsolidationRequest, shape::ConsolidationRequests>>(s, folder)
        }
        "ContributionAndProof" => check::<network::ContributionAndProof>(s, folder),
        "Deposit" => check::<Deposit>(s, folder),
        "DepositData" => check::<DepositData>(s, folder),
        "DepositRequest" => check::<DepositRequest>(s, folder),
        "Deposits" => check::<Seq<Deposit, shape::Deposits>>(s, folder),
        "Eth1Data" => check::<Eth1Data>(s, folder),
        "ExecutionPayload" => check::<ExecutionPayload>(s, folder),
        "ExecutionPayloadBid" => check::<ExecutionPayloadBid>(s, folder),
        "ExecutionPayloadEnvelope" => check::<ExecutionPayloadEnvelope>(s, folder),
        "ExecutionPayloadHeader" => check::<ExecutionPayloadHeader>(s, folder),
        "ExecutionRequests" => check::<ExecutionRequests>(s, folder),
        "Fork" => check::<ForkRecord>(s, folder),
        "HistoricalBatch" => check::<HistoricalBatch>(s, folder),
        "HistoricalSummary" => check::<HistoricalSummary>(s, folder),
        "IndexedAttestation" => check::<IndexedAttestation>(s, folder),
        "IndexedPayloadAttestation" => check::<IndexedPayloadAttestation>(s, folder),
        "KZGProofs" => check::<Seq<Pubkey, shape::Column>>(s, folder),
        "LightClientFinalityUpdate" => check::<light::LightClientFinalityUpdate>(s, folder),
        "LightClientHeader" => check::<light::LightClientHeader>(s, folder),
        "LightClientOptimisticUpdate" => check::<light::LightClientOptimisticUpdate>(s, folder),
        "PayloadAttestation" => check::<PayloadAttestation>(s, folder),
        "PayloadAttestationData" => check::<PayloadAttestationData>(s, folder),
        "PayloadAttestationMessage" => check::<network::PayloadAttestationMessage>(s, folder),
        "PayloadAttestations" => {
            check::<Seq<PayloadAttestation, shape::PayloadAttestations>>(s, folder)
        }
        "PendingAttestation" => check::<PendingAttestation>(s, folder),
        "PendingConsolidation" => check::<PendingConsolidation>(s, folder),
        "PendingDeposit" => check::<PendingDeposit>(s, folder),
        "PendingPartialWithdrawal" => check::<PendingPartialWithdrawal>(s, folder),
        "ProposerPreferences" => check::<network::ProposerPreferences>(s, folder),
        "ProposerSlashing" => check::<ProposerSlashing>(s, folder),
        "ProposerSlashings" => check::<Seq<ProposerSlashing, shape::ProposerSlashings>>(s, folder),
        "SignedBLSToExecutionChange" => check::<SignedBlsToExecutionChange>(s, folder),
        "SignedBeaconBlock" => check::<SignedBeaconBlock>(s, folder),
        "SignedBeaconBlockHeader" => check::<SignedBeaconBlockHeader>(s, folder),
        "SignedContributionAndProof" => check::<network::SignedContributionAndProof>(s, folder),
        "SignedExecutionPayloadBid" => check::<SignedExecutionPayloadBid>(s, folder),
        "SignedExecutionPayloadEnvelope" => check::<SignedExecutionPayloadEnvelope>(s, folder),
        "SignedProposerPreferences" => check::<network::SignedProposerPreferences>(s, folder),
        "SignedVoluntaryExit" => check::<SignedVoluntaryExit>(s, folder),
        "SingleAttestation" => check::<network::SingleAttestation>(s, folder),
        "SyncAggregate" => check::<SyncAggregate>(s, folder),
        "SyncCommittee" => check::<SyncCommittee>(s, folder),
        "SyncCommitteeContribution" => check::<network::SyncCommitteeContribution>(s, folder),
        "Transactions" => check::<Seq<Transaction, shape::Transactions>>(s, folder),
        "Validator" => check::<Validator>(s, folder),
        "ValidatorPQRegistration" => check::<ValidatorPqRegistration>(s, folder),
        "ValidatorPQRegistrationRequest" => check::<ValidatorPqRegistrationRequest>(s, folder),
        "ValidatorPQRegistrationRequests" => {
            check::<Seq<ValidatorPqRegistrationRequest, shape::ValidatorPqRequests>>(s, folder)
        }
        "VoluntaryExit" => check::<VoluntaryExit>(s, folder),
        "VoluntaryExits" => check::<Seq<SignedVoluntaryExit, shape::VoluntaryExits>>(s, folder),
        "Withdrawal" => check::<Withdrawal>(s, folder),
        "WithdrawalRequest" => check::<WithdrawalRequest>(s, folder),
        "WithdrawalRequests" => {
            check::<Seq<WithdrawalRequest, shape::WithdrawalRequests>>(s, folder)
        }
        "Withdrawals" => check::<Seq<Withdrawal, shape::Withdrawals>>(s, folder),
        _ => return None,
    })
}

fn check<T: Ssz + ToJson + FromJson>(s: &Spec, folder: &str) -> Result<(), String> {
    let read =
        |name: &str| fs::read(format!("{folder}/{name}")).map_err(|e| format!("{name}: {e}"));
    let packed = read("serialized.ssz_snappy")?;
    let bytes = snappy::decompress(&packed, 1 << 30).map_err(|e| format!("{e:?}"))?;
    let value = T::read(s, &bytes).map_err(|fault| fault.name().to_string())?;
    let ours = json::parse(&to_json(s, &value)).map_err(|_| "no JSON".to_string())?;
    let back = T::from_json(s, &ours).map_err(|place| format!("{} isn't read", place.0))?;
    if encode(s, &back) != bytes {
        return Err("another value is read".to_string());
    }
    let theirs = yaml::parse(&read("value.yaml")?).map_err(|e| format!("YAML at {}", e.0))?;
    compare(&theirs, &ours)
}

/// The values are equal, but for numbers, which the API has as text.
fn compare(theirs: &Json, ours: &Json) -> Result<(), String> {
    let is_same = match (theirs, ours) {
        (Json::Bool(a), Json::Bool(b)) => a == b,
        (Json::Number(a) | Json::Text(a), Json::Text(b)) => a == b,
        (Json::List(a), Json::List(b)) => {
            for (a, b) in a.iter().zip(b) {
                compare(a, b)?;
            }
            a.len() == b.len()
        }
        (Json::Object(a), Json::Object(b)) => {
            for ((name, a), (other, b)) in a.iter().zip(b) {
                if name != other {
                    return Err(format!("{name}, and {other} here"));
                }
                compare(a, b).map_err(|error| format!("{name}: {error}"))?;
            }
            a.len() == b.len()
        }
        _ => false,
    };
    if is_same {
        return Ok(());
    }
    Err(format!("{}, and {} here", start(theirs), start(ours)))
}

fn start(value: &Json) -> String {
    json::write(value).chars().take(80).collect()
}

fn folders(folder: &str) -> Vec<String> {
    let mut found = Vec::new();
    if let Ok(entries) = fs::read_dir(folder) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                found.push(name.to_string());
            }
        }
    }
    found.sort();
    found
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().collect();
    let Some(root) = arguments.get(1) else {
        eprintln!("usage: vectors FOLDER PRESET/FORK..");
        return ExitCode::FAILURE;
    };
    let (mut same, mut different) = (0u64, 0u64);
    for part in arguments.iter().skip(2) {
        let mut spec = None;
        for fork in FORKS {
            if part.ends_with(&format!("/{}", fork.name())) {
                let is_mainnet = part.starts_with("mainnet");
                spec = Some(if is_mainnet {
                    Spec::mainnet(fork)
                } else {
                    Spec::minimal(fork)
                });
            }
        }
        let Some(s) = spec else {
            eprintln!("{part} is no preset with a fork");
            return ExitCode::FAILURE;
        };
        let types = format!("{root}/{part}/ssz_static");
        for name in folders(&types) {
            for suite in folders(&format!("{types}/{name}")) {
                for case in folders(&format!("{types}/{name}/{suite}")) {
                    let folder = format!("{types}/{name}/{suite}/{case}");
                    // Such a case is no value, and has none.
                    if fs::metadata(format!("{folder}/value.yaml")).is_err() {
                        continue;
                    }
                    match run(&name, &s, &folder) {
                        Some(Ok(())) => same += 1,
                        Some(Err(error)) => {
                            different += 1;
                            println!("DIFFERENT {folder}: {error}");
                        }
                        None => {
                            println!("no JSON for {name}");
                            break;
                        }
                    }
                }
            }
        }
    }
    println!("{same} same, {different} different");
    if different > 0 || same == 0 {
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
