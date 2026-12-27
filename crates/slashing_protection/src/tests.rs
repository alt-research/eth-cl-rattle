use crate::{BadFile, Danger, Protection, Pubkey};

const KEY: Pubkey = [7; 48];

#[test]
fn blocks() {
    let mut protection = Protection::new([1; 32]);
    assert_eq!(protection.sign_block(&KEY, 5, &[1; 32]), Ok(()));
    // The same block again is fine, but not another one.
    assert_eq!(protection.sign_block(&KEY, 5, &[1; 32]), Ok(()));
    assert_eq!(protection.sign_block(&KEY, 5, &[2; 32]), Err(Danger::Block));
    assert_eq!(protection.sign_block(&KEY, 4, &[2; 32]), Err(Danger::Block));
    assert_eq!(protection.sign_block(&KEY, 6, &[2; 32]), Ok(()));
    assert_eq!(protection.sign_block(&[8; 48], 4, &[2; 32]), Ok(()));
}

#[test]
fn votes() {
    let mut protection = Protection::new([1; 32]);
    let mut sign =
        |source, target, root| protection.sign_attestation(&KEY, source, target, &[root; 32]);
    assert_eq!(sign(3, 2, 1), Err(Danger::Backwards));
    assert_eq!(sign(3, 4, 1), Ok(()));
    assert_eq!(sign(3, 4, 1), Ok(()));
    assert_eq!(sign(3, 4, 2), Err(Danger::DoubleVote));
    assert_eq!(sign(2, 5, 2), Err(Danger::SurroundVote));
    assert_eq!(sign(3, 5, 2), Ok(()));
}

#[test]
fn files() {
    let mut protection = Protection::new([1; 32]);
    protection.sign_block(&KEY, 5, &[1; 32]).unwrap();
    protection.sign_attestation(&KEY, 3, 4, &[2; 32]).unwrap();
    let text = protection.export();
    let mut other = Protection::new([1; 32]);
    assert_eq!(other.import(text.as_bytes()), Ok(()));
    assert_eq!(other.export(), text);
    let mut elsewhere = Protection::new([2; 32]);
    assert_eq!(elsewhere.import(text.as_bytes()), Err(BadFile::Network));
    assert_eq!(elsewhere.import(b"{"), Err(BadFile::Json));
    assert_eq!(elsewhere.import(b"{}"), Err(BadFile::Format));
}

/// What a key has signed would count for another key.
#[test]
fn a_file_that_lost_a_digit() {
    let mut protection = Protection::new([1; 32]);
    protection.sign_block(&KEY, 5, &[3; 32]).unwrap();
    let text = protection.export();
    let key = json::to_hex(&KEY);
    for whole in [key, json::to_hex(&[1; 32]), json::to_hex(&[3; 32])] {
        assert_eq!(text.matches(&whole).count(), 1, "{whole}");
        let shorter = &whole[..whole.len() - 1];
        let without_first = format!("0x{}", &whole[3..]);
        let longer = format!("{whole}0");
        for wrong in [shorter, &without_first, &longer, &whole[2..]] {
            let mut other = Protection::new([1; 32]);
            let read = other.import(text.replace(&whole, wrong).as_bytes());
            assert_eq!(read, Err(BadFile::Format), "{wrong}");
            assert_eq!(other.export(), Protection::new([1; 32]).export());
        }
    }
}

#[test]
fn a_file_beside_own_signatures() {
    let mut other = Protection::new([1; 32]);
    other.sign_block(&KEY, 5, &[2; 32]).unwrap();
    other.sign_attestation(&KEY, 1, 9, &[2; 32]).unwrap();
    let mut protection = Protection::new([1; 32]);
    protection.sign_block(&KEY, 5, &[1; 32]).unwrap();
    protection.sign_attestation(&KEY, 3, 4, &[1; 32]).unwrap();
    assert_eq!(protection.import(other.export().as_bytes()), Ok(()));
    // Two different blocks for slot 5 exist now, so neither may be signed again.
    assert_eq!(protection.sign_block(&KEY, 5, &[1; 32]), Err(Danger::Block));
    assert_eq!(protection.sign_block(&KEY, 5, &[2; 32]), Err(Danger::Block));
    assert_eq!(protection.sign_block(&KEY, 6, &[1; 32]), Ok(()));
    // The newest source and the newest target count, whoever signed them.
    let mut sign = |source, target| protection.sign_attestation(&KEY, source, target, &[3; 32]);
    assert_eq!(sign(3, 9), Err(Danger::DoubleVote));
    assert_eq!(sign(2, 10), Err(Danger::SurroundVote));
    assert_eq!(sign(3, 10), Ok(()));
    // A file that can't be read to its end changes nothing.
    let text = protection.export();
    let broken = text.replace("\"10\"", "\"x\"");
    assert_eq!(protection.import(broken.as_bytes()), Err(BadFile::Format));
    assert_eq!(protection.export(), text);
}
