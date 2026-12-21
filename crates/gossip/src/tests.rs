// The names of topics.

use crate::Topic;

#[test]
fn names_are_read_back() {
    let digest = [0x6a, 0x95, 0xa1, 0x09];
    let mut topics = vec![
        Topic::Block,
        Topic::Aggregate,
        Topic::Exit,
        Topic::ProposerSlashing,
        Topic::AttesterSlashing,
        Topic::CredentialsChange,
        Topic::Contribution,
        Topic::Payload,
        Topic::PayloadVote,
        Topic::Bid,
        Topic::Preferences,
    ];
    for subnet in [0, 9, 10, 127] {
        topics.push(Topic::Column(subnet));
        topics.push(Topic::Vote(subnet));
        topics.push(Topic::SyncMessage(subnet));
    }
    for topic in topics {
        assert_eq!(Topic::read(&topic.name(digest)), Some((digest, topic)));
    }
    assert_eq!(
        Topic::Column(120).name(digest),
        b"/eth2/6a95a109/data_column_sidecar_120/ssz_snappy"
    );
    assert_eq!(
        Topic::Vote(63).name(digest),
        b"/eth2/6a95a109/beacon_attestation_63/ssz_snappy"
    );
    assert_eq!(
        Topic::SyncMessage(3).name(digest),
        b"/eth2/6a95a109/sync_committee_3/ssz_snappy"
    );
}

#[test]
fn other_names_are_refused() {
    for name in [
        "",
        "/eth2/",
        "/eth2/6A95a109/beacon_block/ssz_snappy",
        "/eth2/6a95a10/beacon_block/ssz_snappy",
        "/eth2/6a95a109/beacon_block/ssz",
        "/eth2/6a95a109/beacon_blocks/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_01/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_-1/ssz_snappy",
        "/eth2/6a95a109/data_column_sidecar_99999/ssz_snappy",
    ] {
        assert_eq!(Topic::read(name.as_bytes()), None, "{name}");
    }
}
