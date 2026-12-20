// What light clients get.

use crate::beacon::{BeaconBlockHeader, ExecutionPayloadHeader, SyncAggregate, SyncCommittee};
use crate::container;
use crate::lists::Seq;
use crate::{Root, shape};

container! {
    LightClientHeader {
        beacon: BeaconBlockHeader;
        execution: ExecutionPayloadHeader [from Capella until Gloas];
        execution_block_hash: Root [from Gloas];
        execution_branch: Seq<Root, shape::ExecutionBranch> [from Capella];
    }
}

container! {
    LightClientBootstrap {
        header: LightClientHeader;
        current_sync_committee: SyncCommittee;
        current_sync_committee_branch: Seq<Root, shape::CurrentSyncCommitteeBranch>;
    }
}

container! {
    LightClientUpdate {
        attested_header: LightClientHeader;
        next_sync_committee: SyncCommittee;
        next_sync_committee_branch: Seq<Root, shape::NextSyncCommitteeBranch>;
        finalized_header: LightClientHeader;
        finality_branch: Seq<Root, shape::FinalityBranch>;
        sync_aggregate: SyncAggregate;
        signature_slot: u64;
    }
}

container! {
    LightClientFinalityUpdate {
        attested_header: LightClientHeader;
        finalized_header: LightClientHeader;
        finality_branch: Seq<Root, shape::FinalityBranch>;
        sync_aggregate: SyncAggregate;
        signature_slot: u64;
    }
}

container! {
    LightClientOptimisticUpdate {
        attested_header: LightClientHeader;
        sync_aggregate: SyncAggregate;
        signature_slot: u64;
    }
}
