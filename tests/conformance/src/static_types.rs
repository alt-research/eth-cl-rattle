// The encodings and roots of every container in every fork.

use crate::cases::{self, Case, member};
use json::Json;
use types::*;

pub fn run(case: &Case) -> Result<(), String> {
    let s = case.spec()?;
    match case.handler.as_str() {
        "AggregateAndProof" => check::<network::AggregateAndProof>(case, &s),
        "AggregationBits" => check::<Bits<shape::AggregationBits>>(case, &s),
        "Attestation" => check::<Attestation>(case, &s),
        "AttestationData" => check::<AttestationData>(case, &s),
        "Attestations" => check::<Seq<Attestation, shape::Attestations>>(case, &s),
        "AttesterSlashing" => check::<AttesterSlashing>(case, &s),
        "AttesterSlashings" => check::<Seq<AttesterSlashing, shape::AttesterSlashings>>(case, &s),
        "AttestingSet" => check::<AttestingSet>(case, &s),
        "AttestingSetIndices" => check::<Seq<u64, shape::AttestingSetIndices>>(case, &s),
        "AttestingSets" => check::<Seq<AttestingSet, shape::AttestingSets>>(case, &s),
        "AttestingIndices" => check::<Seq<u64, shape::AttestingIndices>>(case, &s),
        "BLSToExecutionChange" => check::<BlsToExecutionChange>(case, &s),
        "BLSToExecutionChanges" => {
            check::<Seq<SignedBlsToExecutionChange, shape::BlsToExecutionChanges>>(case, &s)
        }
        "BeaconBlock" => check::<BeaconBlock>(case, &s),
        "BeaconBlockBody" => check::<BeaconBlockBody>(case, &s),
        "BeaconBlockHeader" => check::<BeaconBlockHeader>(case, &s),
        "BeaconState" => check::<BeaconState>(case, &s),
        "BlobIdentifier" => check::<network::BlobIdentifier>(case, &s),
        "BlobKZGCommitments" => check::<Seq<Pubkey, shape::BlobCommitments>>(case, &s),
        "BlobSidecar" => check::<network::BlobSidecar>(case, &s),
        "Builder" => check::<Builder>(case, &s),
        "BuilderDepositRequest" => check::<BuilderDepositRequest>(case, &s),
        "BuilderDepositRequests" => {
            check::<Seq<BuilderDepositRequest, shape::BuilderDepositRequests>>(case, &s)
        }
        "BuilderExitRequest" => check::<BuilderExitRequest>(case, &s),
        "BuilderExitRequests" => {
            check::<Seq<BuilderExitRequest, shape::BuilderExitRequests>>(case, &s)
        }
        "BuilderPQRegistration" => check::<BuilderPqRegistration>(case, &s),
        "BuilderPQRegistrationRequest" => check::<BuilderPqRegistrationRequest>(case, &s),
        "BuilderPQRegistrationRequests" => {
            check::<Seq<BuilderPqRegistrationRequest, shape::BuilderPqRequests>>(case, &s)
        }
        "BuilderPendingPayment" => check::<BuilderPendingPayment>(case, &s),
        "BuilderPendingWithdrawal" => check::<BuilderPendingWithdrawal>(case, &s),
        "CellsBitList" => check::<Bits<shape::Column>>(case, &s),
        "Checkpoint" => check::<Checkpoint>(case, &s),
        "ConsolidationRequest" => check::<ConsolidationRequest>(case, &s),
        "ConsolidationRequests" => {
            check::<Seq<ConsolidationRequest, shape::ConsolidationRequests>>(case, &s)
        }
        "ContributionAndProof" => check::<network::ContributionAndProof>(case, &s),
        "DataColumn" => check::<Seq<network::Cell, shape::Column>>(case, &s),
        "DataColumnSidecar" => check::<network::DataColumnSidecar>(case, &s),
        "DataColumnsByRootIdentifier" => check::<network::DataColumnsByRootIdentifier>(case, &s),
        "Deposit" => check::<Deposit>(case, &s),
        "DepositData" => check::<DepositData>(case, &s),
        "DepositMessage" => check::<DepositMessage>(case, &s),
        "DepositRequest" => check::<DepositRequest>(case, &s),
        "Deposits" => check::<Seq<Deposit, shape::Deposits>>(case, &s),
        "Eth1Block" => check::<network::Eth1Block>(case, &s),
        "Eth1Data" => check::<Eth1Data>(case, &s),
        "ExecutionPayload" => check::<ExecutionPayload>(case, &s),
        "ExecutionPayloadBid" => check::<ExecutionPayloadBid>(case, &s),
        "ExecutionPayloadEnvelope" => check::<ExecutionPayloadEnvelope>(case, &s),
        "ExecutionPayloadHeader" => check::<ExecutionPayloadHeader>(case, &s),
        "ExecutionRequests" => check::<ExecutionRequests>(case, &s),
        "Fork" => check::<ForkRecord>(case, &s),
        "ForkData" => check::<ForkData>(case, &s),
        "HistoricalBatch" => check::<HistoricalBatch>(case, &s),
        "HistoricalSummary" => check::<HistoricalSummary>(case, &s),
        "IndexedAttestation" => check::<IndexedAttestation>(case, &s),
        "IndexedPayloadAttestation" => check::<IndexedPayloadAttestation>(case, &s),
        "KZGProofs" => check::<Seq<Pubkey, shape::Column>>(case, &s),
        "LightClientBootstrap" => check::<light::LightClientBootstrap>(case, &s),
        "LightClientFinalityUpdate" => check::<light::LightClientFinalityUpdate>(case, &s),
        "LightClientHeader" => check::<light::LightClientHeader>(case, &s),
        "LightClientOptimisticUpdate" => check::<light::LightClientOptimisticUpdate>(case, &s),
        "LightClientUpdate" => check::<light::LightClientUpdate>(case, &s),
        "MatrixEntry" => check::<network::MatrixEntry>(case, &s),
        "NewPayloadRequest" => check::<NewPayloadRequest>(case, &s),
        "PartialDataColumnGroupID" => check::<network::PartialDataColumnGroupId>(case, &s),
        "PartialDataColumnHeader" => check::<network::PartialDataColumnHeader>(case, &s),
        "PartialDataColumnPartsMetadata" => {
            check::<network::PartialDataColumnPartsMetadata>(case, &s)
        }
        "PartialDataColumnSidecar" => check::<network::PartialDataColumnSidecar>(case, &s),
        "PayloadAttestation" => check::<PayloadAttestation>(case, &s),
        "PayloadAttestationData" => check::<PayloadAttestationData>(case, &s),
        "PayloadAttestationMessage" => check::<network::PayloadAttestationMessage>(case, &s),
        "PayloadAttestations" => {
            check::<Seq<PayloadAttestation, shape::PayloadAttestations>>(case, &s)
        }
        "PendingAttestation" => check::<PendingAttestation>(case, &s),
        "PendingConsolidation" => check::<PendingConsolidation>(case, &s),
        "PendingDeposit" => check::<PendingDeposit>(case, &s),
        "PendingPartialWithdrawal" => check::<PendingPartialWithdrawal>(case, &s),
        "PowBlock" => check::<network::PowBlock>(case, &s),
        "ProposerPreferences" => check::<network::ProposerPreferences>(case, &s),
        "ProposerSlashing" => check::<ProposerSlashing>(case, &s),
        "ProposerSlashings" => check::<Seq<ProposerSlashing, shape::ProposerSlashings>>(case, &s),
        "SetSweepThresholdRequest" => check::<SetSweepThresholdRequest>(case, &s),
        "SweepThresholdRequests" => {
            check::<Seq<SetSweepThresholdRequest, shape::SweepThresholdRequests>>(case, &s)
        }
        "SignedAggregateAndProof" => check::<network::SignedAggregateAndProof>(case, &s),
        "SignedBLSToExecutionChange" => check::<SignedBlsToExecutionChange>(case, &s),
        "SignedBeaconBlock" => check::<SignedBeaconBlock>(case, &s),
        "SignedBeaconBlockHeader" => check::<SignedBeaconBlockHeader>(case, &s),
        "SignedContributionAndProof" => check::<network::SignedContributionAndProof>(case, &s),
        "SignedExecutionPayloadBid" => check::<SignedExecutionPayloadBid>(case, &s),
        "SignedExecutionPayloadEnvelope" => check::<SignedExecutionPayloadEnvelope>(case, &s),
        "SignedProposerPreferences" => check::<network::SignedProposerPreferences>(case, &s),
        "SignedVoluntaryExit" => check::<SignedVoluntaryExit>(case, &s),
        "SigningData" => check::<SigningData>(case, &s),
        "SingleAttestation" => check::<network::SingleAttestation>(case, &s),
        "SyncAggregate" => check::<SyncAggregate>(case, &s),
        "SyncAggregatorSelectionData" => check::<network::SyncAggregatorSelectionData>(case, &s),
        "SyncCommittee" => check::<SyncCommittee>(case, &s),
        "SyncCommitteeContribution" => check::<network::SyncCommitteeContribution>(case, &s),
        "SyncCommitteeMessage" => check::<network::SyncCommitteeMessage>(case, &s),
        "Transactions" => check::<Seq<Transaction, shape::Transactions>>(case, &s),
        "Validator" => check::<Validator>(case, &s),
        "ValidatorPQRegistration" => check::<ValidatorPqRegistration>(case, &s),
        "ValidatorPQRegistrationRequest" => check::<ValidatorPqRegistrationRequest>(case, &s),
        "ValidatorPQRegistrationRequests" => {
            check::<Seq<ValidatorPqRegistrationRequest, shape::ValidatorPqRequests>>(case, &s)
        }
        "VoluntaryExit" => check::<VoluntaryExit>(case, &s),
        "VRFProof" => check::<VrfProof>(case, &s),
        "VoluntaryExitRequest" => check::<VoluntaryExitRequest>(case, &s),
        "VoluntaryExitRequests" => {
            check::<Seq<VoluntaryExitRequest, shape::VoluntaryExitRequests>>(case, &s)
        }
        "XMSSSignature" => check::<PqSignature>(case, &s),
        "XMSSSignatures" => check::<Seq<PqSignature, shape::PqSignatures>>(case, &s),
        "VoluntaryExits" => check::<Seq<SignedVoluntaryExit, shape::VoluntaryExits>>(case, &s),
        "Withdrawal" => check::<Withdrawal>(case, &s),
        "WithdrawalRequest" => check::<WithdrawalRequest>(case, &s),
        "WithdrawalRequests" => {
            check::<Seq<WithdrawalRequest, shape::WithdrawalRequests>>(case, &s)
        }
        "Withdrawals" => check::<Seq<Withdrawal, shape::Withdrawals>>(case, &s),
        other => Err(format!("no type {other}")),
    }
}

fn check<T: Ssz + Clone + PartialEq>(case: &Case, s: &Spec) -> Result<(), String> {
    let bytes = case.bytes("serialized")?;
    let decoded = T::read(s, &bytes);
    if case.has("meta.yaml")
        && matches!(
            case.yaml("meta.yaml")?.get("valid"),
            Some(Json::Bool(false))
        )
    {
        return match decoded {
            Ok(_) => Err("accepted an encoding over the limit".to_string()),
            Err(_) => Ok(()),
        };
    }
    let mut value = decoded.map_err(|fault| fault.name().to_string())?;
    if encode(s, &value) != bytes {
        return Err("encodes differently".to_string());
    }
    let root: Root = cases::fixed(member(&case.yaml("roots.yaml")?, "root")?)?;
    if value.root(s) != root {
        return Err(format!("root is {}", json::to_hex(&value.root(s))));
    }
    // Once more through the trees that long lists remember.
    value.refresh(s);
    if value.root(s) != root {
        return Err("remembered root differs".to_string());
    }
    Ok(())
}
