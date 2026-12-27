// The keys, keystores and deposits that other clients keep for their tests:
//
//     OTHERS=folder cargo test --release -p others_keys --test keys -- --nocapture

use beacon_api::FromJson;
use bls::{Fr, SecretKey};
use hashes::sha256;
use json::{Json, to_hex};
use keystore::{BadKeystore, Derivation, Keystore, Path, Random, child_key, key_at, master_key};
use others_keys::*;
use transition::signing::{domain, signing_root};
use types::{DepositData, DepositMessage, Fork, SignedBlsToExecutionChange, Spec, Ssz};

/// The password and the secret of the examples in EIP-2335, which most clients use.
const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const SECRET: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

const DOMAIN_DEPOSIT: [u8; 4] = [3, 0, 0, 0];

fn public_key(secret: &[u8; 32]) -> [u8; 48] {
    SecretKey::from_bytes(secret)
        .unwrap()
        .public_key()
        .to_bytes()
}

/// A decimal number as a secret key.
fn decimal(digits: &str) -> [u8; 32] {
    let mut bytes = config::wide_number(digits).unwrap();
    bytes.reverse();
    bytes
}

/// The well-known key of a validator of a test network: the hash of its number, little-endian.
fn interop_key(index: u64) -> [u8; 32] {
    let mut number = [0; 32];
    number[..8].copy_from_slice(&index.to_le_bytes());
    let mut hash = sha256(&number);
    hash.reverse();
    Fr::from_hash(&hash).to_bytes()
}

#[test]
fn keys_of_test_networks() {
    let Some(others) = others("the keys of test networks") else {
        return;
    };
    let path = "lighthouse/common/eth2_interop_keypairs/specs/keygen_10_validators.yaml";
    let mut tally = Tally::new(path);
    let file = yaml::parse(&others.bytes(path)).unwrap();
    for (i, pair) in file.items().iter().enumerate() {
        let secret = interop_key(i as u64);
        tally.compare("secret", to_hex(&secret).as_str(), text(pair, "privkey"));
        let public = to_hex(&public_key(&secret));
        tally.compare("public", public.as_str(), text(pair, "pubkey"));
    }
    tally.end();

    let path = "grandine/interop/src/lib.rs";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let pairs = literals(between(&source, "let expected_keypairs = [", "];"));
    for (i, pair) in pairs.chunks(2).enumerate() {
        let secret = interop_key(i as u64);
        tally.compare("secret", secret, fixed(&pair[0]));
        tally.compare("public", public_key(&secret), fixed(&pair[1]));
    }
    tally.end();
}

/// EIP-2333.
#[test]
fn keys_from_seeds() {
    let Some(others) = others("the keys from seeds") else {
        return;
    };
    // Each of these names a seed, the key at the root, and one child of it.
    for (path, marker, names) in [
        (
            "lighthouse/crypto/eth2_key_derivation/tests/eip2333_vectors.rs",
            "assert_vector_passes(RawTestVector {",
            ["seed:", "master_sk:", "child_index:", "child_sk:"],
        ),
        (
            "prysm/validator/keymanager/derived/eip_test.go",
            "name: \"Case ",
            ["seed:", "masterSK:", "childIndex:", "childSK:"],
        ),
    ] {
        let mut tally = Tally::new(path);
        let source = others.text(path);
        for part in parts(&source, marker) {
            let value = |name: &str| literal(from(part, name)).unwrap().0;
            let seed = bytes_of(&value(names[0]));
            let index = from(part, names[2])[names[2].len()..].trim_start();
            let index = &index[..index.find(',').unwrap()];
            let master = master_key(&seed).unwrap();
            tally.compare("master", master, decimal(&value(names[1])));
            let child = child_key(&master, index.parse().unwrap()).unwrap();
            tally.compare("child", child, decimal(&value(names[3])));
        }
        tally.end();
    }

    // Two seeds of the staking tool, with the keys of three validators each.
    let path = "nimbus/tests/test_keystore.nim";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let suite = from(&source, "suite \"eth2.0-deposits-cli compatibility\"");
    for part in parts(suite, "test \"restoring mnemonic") {
        let value = |name: &str| literal(from(part, name)).unwrap().0;
        let seed = bytes_of(&value("(distinctBase seed) =="));
        if part.contains("masterKey.toHex") {
            let master = master_key(&seed).unwrap();
            tally.compare("master", master, fixed(&value("masterKey.toHex")));
        }
        for i in 0..3 {
            let signing = key_at(&seed, &Path::signing(i)).unwrap();
            let theirs = fixed(&value(&format!("v{}SK.toHex", i + 1)));
            tally.compare("signing key", signing, theirs);
            let withdrawal = key_at(&seed, &Path::withdrawal(i)).unwrap();
            let theirs = fixed(&value(&format!("v{}WK.toHex", i + 1)));
            tally.compare("withdrawal key", withdrawal, theirs);
        }
    }
    tally.end();
}

/// EIP-2334.
#[test]
fn paths() {
    let Some(others) = others("the paths of keys") else {
        return;
    };
    let path = "nimbus/tests/test_keystore.nim";
    let mut tally = Tally::new(&format!("{path}, paths"));
    let source = others.text(path);
    let test = between(&source, "test \"Key path validation\"", "\n  test ");
    for line in parts(test, "validateKeyPath(") {
        let text = literal(line).unwrap().0;
        let is_fine = line.contains(".isOk");
        assert_ne!(is_fine, line.contains(".isErr"));
        tally.compare(&text, Path::parse(&text).is_some(), is_fine);
    }
    tally.end();
}

fn open(text: &str, password: &str) -> Result<[u8; 32], BadKeystore> {
    Keystore::from_json(text.as_bytes())?.open_key(password)
}

/// The Keystore again from its secret, with the same random bytes.
fn seal_again(text: &str, password: &str) -> Json {
    let keystore = Keystore::from_json(text.as_bytes()).unwrap();
    let random = Random {
        salt: [0; 32],
        start: keystore.start,
        uuid: [0; 16],
    };
    let sealed = Keystore::seal_with(
        &keystore.open_key(password).unwrap(),
        password,
        &keystore.path,
        keystore.derivation.clone(),
        &random,
    );
    json::parse(sealed.unwrap().to_json().as_bytes()).unwrap()
}

/// Whether a keystore opens to the secret of EIP-2335, and is written the same again.
fn check_example(tally: &mut Tally, name: &str, text: &str) {
    tally.compare(name, open(text, PASSWORD), Ok(fixed(SECRET)));
    let theirs = json::parse(text.as_bytes()).unwrap();
    let ours = seal_again(text, PASSWORD);
    for member in ["crypto", "path", "version"] {
        let found = difference(at(&ours, member), at(&theirs, member), member);
        tally.compare(&format!("{name}, written again"), found, None);
    }
    let wrong = open(text, "invalidpassword");
    tally.compare("a wrong password", wrong, Err(BadKeystore::Password));
}

const LOOSE: &str = "EIP-2335 lets a file have more members, and lets it leave out the public key";

/// Lighthouse takes no member that it doesn't know.
#[test]
fn keystores_of_lighthouse() {
    let Some(others) = others("the keystores of Lighthouse") else {
        return;
    };
    let path = "lighthouse/crypto/eth2_keystore/tests/json.rs";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    for part in parts(&source, "\nfn ") {
        let name = &part[..part.find('(').unwrap()];
        let text = literal(part).unwrap().0;
        let read = Keystore::from_json(text.as_bytes());
        if part.contains(").is_ok());") {
            tally.compare(name, read.err(), None);
        } else if part.contains("Error::InvalidPassword") {
            let opened = open(&text, "testpassword");
            tally.compare(name, opened, Err(BadKeystore::Password));
        } else {
            assert!(part.contains("Err(Error::InvalidJson(_)) => {}"), "{name}");
            if name.contains("additional") || ["checksum_params", "missing_pubkey"].contains(&name)
            {
                tally.differs(name, LOOSE, read.is_ok());
            } else {
                tally.check(name, read.is_err());
            }
        }
    }
    tally.end();

    let path = "lighthouse/crypto/eth2_keystore/tests/eip2335_vectors.rs";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    for part in parts(&source, "let vector = ") {
        let text = literal(part).unwrap().0;
        let uuid = literal(from(part, "Uuid::parse_str")).unwrap().0;
        let place = literal(from(part, "keystore.path()")).unwrap().0;
        let keystore = Keystore::from_json(text.as_bytes()).unwrap();
        tally.compare("uuid", keystore.uuid, uuid);
        tally.compare("path", keystore.path, place);
        let opened = open(&text, "testpassword");
        tally.compare("secret", opened, Ok(fixed(SECRET)));
    }
    tally.end();
}

#[test]
fn keystores_of_teku() {
    let Some(others) = others("the keystores of Teku") else {
        return;
    };
    let folder =
        "teku/infrastructure/bls-keystore/src/test/resources/tech/pegasys/teku/bls/keystore";
    let mut tally = Tally::new(folder);
    let mut count = 0;
    for path in others.files(folder, ".json") {
        let name = path.rsplit('/').next().unwrap();
        let text = others.text(&path);
        match name {
            "scryptTestVector.json" | "pbkdf2TestVector.json" => {
                check_example(&mut tally, name, &text);
            }
            // It has members that the EIP doesn't know.
            "scryptExtraFieldTestVector.json" => {
                tally.compare(name, open(&text, PASSWORD), Ok(fixed(SECRET)));
            }
            "scryptTestVectorWithMissingPathAndUUID.json" => tally.differs(
                name,
                "EIP-2335 wants a UUID",
                open(&text, PASSWORD) == Err(BadKeystore::Format),
            ),
            // Teku's tests expect that all the others can't be read.
            _ => {
                count += 1;
                tally.check(name, Keystore::from_json(text.as_bytes()).is_err());
            }
        }
    }
    assert_eq!(count, 7, "Teku has other files now");
    tally.end();

    let folder = "teku/validator/client/src/test/resources";
    let mut tally = Tally::new(folder);
    for name in ["scryptTestVector", "pbkdf2TestVector", "testKeystore"] {
        let text = others.text(&format!("{folder}/{name}.json"));
        let opened = open(&text, "testpassword");
        tally.compare(name, opened.map(|_| ()), Ok(()));
        let opened = open(&text, "badpassword");
        tally.compare(name, opened, Err(BadKeystore::Password));
    }
    tally.end();
}

#[test]
fn keystores_of_nimbus() {
    let Some(others) = others("the keystores of Nimbus") else {
        return;
    };
    let path = "nimbus/tests/test_keystore.nim";
    let mut tally = Tally::new(&format!("{path}, keystores"));
    let source = others.text(path);
    let vector = |name: &str| literal(from(&source, &format!("  {name} = "))).unwrap().0;
    check_example(&mut tally, "scryptVector", &vector("scryptVector"));
    check_example(&mut tally, "pbkdf2Vector", &vector("pbkdf2Vector"));
    let more = vector("pbkdf2Vector2");
    tally.compare("pbkdf2Vector2", open(&more, PASSWORD), Ok(fixed(SECRET)));
    let prysm = Keystore::from_json(vector("prysmKeystore").as_bytes());
    let uuid = "39796eb1-2e43-4353-9f13-5211c7ddc58c".to_string();
    tally.compare(
        "prysmKeystore",
        prysm.map(|keystore| keystore.uuid),
        Ok(uuid),
    );

    let good = vector("pbkdf2Vector");
    for password in ["wrong pass", ""] {
        tally.check("a wrong password", open(&good, password).is_err());
    }
    for text in ["{\"a\": 0}", "", "{}"] {
        tally.check(text, open(text, "").is_err());
    }
    // A digit of the salt, of the checksum and of the message.
    for digits in ["f876", "75ea", "b722"] {
        assert!(good.contains(digits));
        let changed = good.replace(digits, "1234");
        tally.check(digits, open(&changed, PASSWORD).is_err());
    }
    let file = json::parse(good.as_bytes()).unwrap();
    let unknown = Some(Json::Text("invalid".to_string()));
    let changed = json::write(&with(&file, "crypto/kdf/function", unknown));
    let opened = open(&changed, PASSWORD);
    tally.compare("function", opened, Err(BadKeystore::Function));
    tally.end();
}

#[test]
fn keystores_of_grandine() {
    let Some(others) = others("the keystores of Grandine") else {
        return;
    };
    let path = "grandine/eip_2335/src/lib.rs";
    let mut tally = Tally::new(path);
    let source = others.text(path);
    let tests = from(&source, "mod tests {");
    let good = between(tests, "#[test_case(", "fn successfully_decrypts");
    let mut rest = good;
    let mut count = 0;
    while let Some((text, after)) = literal(rest) {
        if text.contains("\"crypto\"") {
            count += 1;
            tally.compare("secret", open(&text, PASSWORD), Ok(fixed(SECRET)));
        }
        rest = after;
    }
    assert_eq!(count, 3);
    let test = from(tests, "fn rejects_secret_key_that_does_not_match_pubkey");
    let (text, _) = literal(from(test, "let keystore_json = ")).unwrap();
    let opened = open(&text, PASSWORD);
    tally.compare("another public key", opened, Err(BadKeystore::Key));
    tally.end();
}

/// The deposits that the staking tool made for Lighthouse, from a mnemonic that all may know:
/// eleven times `test`, and `waste`.
#[test]
fn deposits() {
    let Some(others) = others("the deposits") else {
        return;
    };
    // What BIP-39 makes of the mnemonic, without a password.
    let seed = bytes_of(
        "fc9302bd84a9e5d68366989a63a93b06f2943d4e6fe9363e9b8f54ef3b80895d\
         253422beef30200041e0e89bbab37d0c1a9d8df333bc579e4bf263e2ef9fd00e",
    );
    // The address to which the stake is paid out, if it's one.
    let address = "0f51bb10119727a7e5ea3538074fb341f56b09ad";
    let folder = "lighthouse/validator_manager/test_vectors/vectors";
    let mut tally = Tally::new(folder);
    let mut deposits = 0;
    for path in others.files(folder, ".json") {
        // Such as `hoodi_first_1024_count_3_prefix_0x00_eth1_false`.
        let name = path.split('/').nth(4).unwrap();
        let words: Vec<&str> = name.split('_').collect();
        let (first, count) = (words[2].parse::<u32>().unwrap(), words[4]);
        let file = others.json(&path);
        tally.compare(name, file.items().len().to_string().as_str(), count);
        for (i, theirs) in file.items().iter().enumerate() {
            deposits += 1;
            let account = first + i as u32;
            let key = key_at(&seed, &Path::signing(account)).unwrap();
            let mut credentials = [0; 32];
            if words[6] == "0x00" {
                let withdrawal = key_at(&seed, &Path::withdrawal(account)).unwrap();
                credentials = sha256(&public_key(&withdrawal));
                credentials[0] = 0;
            } else {
                credentials[..1].copy_from_slice(&bytes_of(words[6]));
                credentials[12..].copy_from_slice(&bytes_of(address));
            }
            let s = Spec::mainnet(Fork::Phase0);
            let version: [u8; 4] = fixed(text(theirs, "fork_version"));
            if words[0] == "mainnet" {
                assert_eq!(version, s.version_of(Fork::Phase0));
            }
            let message = DepositMessage {
                pubkey: public_key(&key),
                withdrawal_credentials: credentials,
                amount: 32_000_000_000,
            };
            let domain = domain(&s, DOMAIN_DEPOSIT, version, [0; 32]);
            let root = signing_root(&s, &message, &domain);
            let signature = SecretKey::from_bytes(&key).unwrap().sign(&root).to_bytes();
            let data = DepositData {
                pubkey: message.pubkey,
                withdrawal_credentials: message.withdrawal_credentials,
                amount: message.amount,
                signature,
            };
            for (member, ours) in [
                ("pubkey", data.pubkey.to_vec()),
                ("withdrawal_credentials", credentials.to_vec()),
                ("signature", signature.to_vec()),
                ("deposit_message_root", message.root(&s).to_vec()),
                ("deposit_data_root", data.root(&s).to_vec()),
            ] {
                let theirs = bytes_of(text(theirs, member));
                tally.compare(&format!("{name}, {member}"), ours, theirs);
            }
            tally.compare("amount", data.amount, number(theirs, "amount"));
        }
    }
    println!("{deposits} deposits");
    tally.end();
}

/// Changes of the withdrawal credentials, signed for mainnet with the keys of test networks.
#[test]
fn changes_of_credentials() {
    let Some(others) = others("the changes of credentials") else {
        return;
    };
    let s = Spec::mainnet(Fork::Capella);
    let folder = "prysm/cmd/prysmctl/validator/testdata";
    for name in ["change-operations", "change-operations-multiple"] {
        let path = format!("{folder}/{name}.json");
        let mut tally = Tally::new(&path);
        for theirs in others.json(&path).items() {
            let Ok(change) = SignedBlsToExecutionChange::from_json(&s, theirs) else {
                tally.check("it can be read", false);
                continue;
            };
            // The keys are the interop ones. Which network the signatures are for isn't said,
            // and Prysm's tests never check them.
            let is_known = (0..8).any(|index| {
                let key = SecretKey::from_bytes(&interop_key(index)).unwrap();
                key.public_key().to_bytes() == change.message.from_bls_pubkey
            });
            tally.check("the key", is_known);
            let bytes = beacon_api::to_json(&s, &change);
            let again = json::parse(&bytes).unwrap();
            tally.compare("written again", difference(&again, theirs, ""), None);
        }
        tally.end();
    }
}

/// Learned from Lighthouse, whose tests have no files for it: nobody can make this program use
/// up its memory with a keystore.
#[test]
fn numbers_without_a_meaning() {
    let example = |function: &str, params: &str| {
        format!(
            r#"{{"crypto":{{"kdf":{{"function":"{function}","params":{{{params},"salt":"00"}},"message":""}},
            "checksum":{{"function":"sha256","params":{{}},"message":"{SECRET}"}},
            "cipher":{{"function":"aes-128-ctr","params":{{"iv":"00000000000000000000000000000000"}},"message":"{SECRET}"}}}},
            "path":"","uuid":"64625def-3331-4eea-ab6f-782f3ed16a83","version":4}}"#
        )
    };
    for params in [
        r#""dklen":32,"n":1,"p":1,"r":8"#,
        r#""dklen":32,"n":16,"p":0,"r":8"#,
        r#""dklen":32,"n":16,"p":1,"r":0"#,
        r#""dklen":32,"n":17,"p":1,"r":8"#,
        r#""dklen":32,"n":2147483648,"p":1,"r":8"#,
        r#""dklen":32,"n":262144,"p":1,"r":4294967295"#,
        r#""dklen":32,"n":16,"p":4294967295,"r":4294967295"#,
        r#""dklen":31,"n":16,"p":1,"r":8"#,
    ] {
        let opened = open(&example("scrypt", params), "");
        assert_eq!(opened, Err(BadKeystore::Cost), "{params}");
    }
    for params in [
        r#""dklen":32,"c":80000001,"prf":"hmac-sha256""#,
        r#""dklen":32,"c":0,"prf":"hmac-sha256""#,
        r#""dklen":0,"c":1,"prf":"hmac-sha256""#,
    ] {
        let opened = open(&example("pbkdf2", params), "");
        assert_eq!(opened, Err(BadKeystore::Cost), "{params}");
    }
    let derivation = Derivation::Pbkdf2 {
        rounds: 1,
        salt: vec![0],
    };
    let good = Keystore::from_json(
        example("pbkdf2", r#""dklen":32,"c":1,"prf":"hmac-sha256""#).as_bytes(),
    );
    assert_eq!(good.unwrap().derivation, derivation);
}
