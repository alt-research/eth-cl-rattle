use super::*;
use crate::aes::encrypt;
use crate::derive::{lamport_root, reduce};
use crate::scrypt::salsa;

fn bytes(text: &str) -> Vec<u8> {
    json::hex(&text.replace([' ', '\n'], "")).unwrap()
}

fn fixed<const N: usize>(text: &str) -> [u8; N] {
    bytes(text).try_into().unwrap()
}

/// A decimal number, as the EIPs write keys.
fn decimal(digits: &str) -> Secret {
    let mut out = [0u8; 32];
    for digit in digits.bytes() {
        let mut carry = (digit - b'0') as u32;
        for byte in out.iter_mut().rev() {
            carry += *byte as u32 * 10;
            *byte = carry as u8;
            carry >>= 8;
        }
        assert_eq!(carry, 0);
    }
    out
}

/// FIPS 197, appendices B and C.1, and the S-box at a few places of figure 7.
#[test]
fn aes_blocks() {
    let block = encrypt(
        &fixed("2b7e151628aed2a6abf7158809cf4f3c"),
        &fixed("3243f6a8885a308d313198a2e0370734"),
    );
    assert_eq!(block, fixed("3925841d02dc09fbdc118597196a0b32"));
    let block = encrypt(
        &fixed("000102030405060708090a0b0c0d0e0f"),
        &fixed("00112233445566778899aabbccddeeff"),
    );
    assert_eq!(block, fixed("69c4e0d86a7b0430d8cdb78070b4c55a"));
    let places = [(0x00, 0x63), (0x01, 0x7c), (0x53, 0xed), (0xff, 0x16)];
    for (from, to) in places {
        assert_eq!(crate::aes::substitute(from), to);
    }
}

/// NIST SP 800-38A, F.5.1.
#[test]
fn aes_counter() {
    let key = fixed("2b7e151628aed2a6abf7158809cf4f3c");
    let start = fixed("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
    let plain = bytes(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
         30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    let secret = bytes(
        "874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff
         5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee",
    );
    assert_eq!(aes128_ctr(&key, &start, &plain), secret);
    assert_eq!(aes128_ctr(&key, &start, &secret), plain);
    // The counter has 128 bits, and starts again at zero.
    let zeros = [0; 32];
    let wrapped = aes128_ctr(&key, &[0xff; 16], &zeros);
    assert_eq!(wrapped[16..], encrypt(&key, &[0; 16]));
}

/// RFC 4231, cases 1, 2 and 6, whose key is longer than a block.
#[test]
fn hmac_codes() {
    let code = hmac_sha256(&[0x0b; 20], b"Hi There");
    let right = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";
    assert_eq!(code, fixed(right));
    let code = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let right = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843";
    assert_eq!(code, fixed(right));
    let text = b"Test Using Larger Than Block-Size Key - Hash Key First";
    let right = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54";
    assert_eq!(hmac_sha256(&[0xaa; 131], text), fixed(right));
}

/// RFC 5869, appendix A.1 and A.3.
#[test]
fn hkdf() {
    let secret = [0x0b; 22];
    let key = hkdf_extract(&bytes("000102030405060708090a0b0c"), &secret);
    let right = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5";
    assert_eq!(key, fixed(right));
    let long = hkdf_expand(&key, &bytes("f0f1f2f3f4f5f6f7f8f9"), 42);
    let right =
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
    assert_eq!(long, bytes(right));
    let long = hkdf_expand(&hkdf_extract(&[], &secret), &[], 42);
    let right =
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8";
    assert_eq!(long, bytes(right));
}

/// RFC 7914, section 11.
#[test]
fn pbkdf2_keys() {
    let right = "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783";
    assert_eq!(pbkdf2(b"passwd", b"salt", 1, 64), bytes(right));
    let right = "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56
                 a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d";
    assert_eq!(pbkdf2(b"Password", b"NaCl", 80000, 64), bytes(right));
    assert_eq!(pbkdf2(b"passwd", b"salt", 1, 0), []);
}

/// RFC 7914, section 8.
#[test]
fn salsa_core() {
    let mut block = [0u32; 16];
    let start = bytes(
        "7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d
         ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e",
    );
    for (word, part) in block.iter_mut().zip(start.chunks(4)) {
        *word = u32::from_le_bytes(part.try_into().unwrap());
    }
    salsa(&mut block);
    let end: Vec<u8> = block.iter().flat_map(|word| word.to_le_bytes()).collect();
    let right = "a41f859c6608cc993b81cacb020cef05044b2181a2fd337dfd7b1c6396682f29
                 b4393168e3c9e6bcfe6bc5b7a06d96bae424cc102c91745c24ad673dc7618f81";
    assert_eq!(end, bytes(right));
}

fn check_scrypt(password: &str, salt: &str, n: u32, r: u32, p: u32, right: &str) {
    let key = scrypt(password.as_bytes(), salt.as_bytes(), &Cost { n, r, p }, 64);
    assert_eq!(key.unwrap(), bytes(right));
}

/// RFC 7914, section 12, whose first example has those of sections 9 and 10
/// in it.
#[test]
fn scrypt_keys() {
    let right = "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442
                 fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906";
    check_scrypt("", "", 16, 1, 1, right);
    let right = "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b373162
                 2eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640";
    check_scrypt("password", "NaCl", 1024, 8, 16, right);
    let right = "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2
                 d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887";
    check_scrypt("pleaseletmein", "SodiumChloride", 16384, 8, 1, right);
}

/// The last one takes 1 GiB: `cargo test --release -p keystore -- --ignored`.
#[test]
#[ignore = "takes 1 GiB of memory"]
fn scrypt_with_much_memory() {
    let right = "2101cb9b6a511aaeaddbbe09cf70f881ec568d574a2ffd4dabe5ee9820adaa47
                 8e56fd8f4ba5d09ffa1c6d927c40f4c337304049e8a952fbcbf45c6fa77a41a4";
    check_scrypt("pleaseletmein", "SodiumChloride", 1 << 20, 8, 1, right);
}

#[test]
fn scrypt_costs() {
    let costs = [
        (0, 8, 1),
        (1, 8, 1),
        (1000, 8, 1),
        (1024, 0, 1),
        (1024, 8, 0),
        (1 << 16, 1, 1),
        (1 << 21, 8, 1),
        (1 << 20, 8, 5),
        (1 << 31, u32::MAX, u32::MAX),
    ];
    for (n, r, p) in costs {
        assert_eq!(scrypt(b"", b"", &Cost { n, r, p }, 32), None);
    }
}

/// The parts are held twice beside the memory, so large parts are refused too, even if the
/// memory and the work are allowed. The memory of the first is 1 GiB, but its four parts have
/// 2 GiB, and before they were refused it took 5.5 GiB and 81 s on a test machine.
#[test]
fn scrypt_refuses_large_parts() {
    for (n, r, p) in [(2, 1 << 22, 4), (2, 1 << 14, 256), (2, 1, (1 << 17) + 1)] {
        assert!(!Cost { n, r, p }.is_fine());
        assert_eq!(scrypt(b"", b"", &Cost { n, r, p }, 32), None);
    }
    for (n, r, p) in [(16, 1, 1), (1024, 8, 16), (1 << 20, 8, 1), (2, 1, 1 << 17)] {
        assert!(Cost { n, r, p }.is_fine());
    }
}

/// The most memory that the program held so far, from Linux.
fn peak_memory() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|line| line.starts_with("VmHWM"));
    line.unwrap_or("VmHWM unknown").to_string()
}

/// How much memory scrypt takes with the cost `SCRYPT_COST=n,r,p`:
/// `cargo test --release -p keystore --lib scrypt_memory -- --ignored --nocapture`.
#[test]
#[ignore = "takes as much memory as it asks for"]
fn scrypt_memory() {
    let cost = std::env::var("SCRYPT_COST").unwrap_or_else(|_| "16384,8,1".to_string());
    let numbers: Vec<u32> = cost.split(',').map(|part| part.parse().unwrap()).collect();
    let cost = Cost {
        n: numbers[0],
        r: numbers[1],
        p: numbers[2],
    };
    let start = std::time::Instant::now();
    let key = scrypt(b"password", b"salt", &cost, 32);
    println!(
        "scrypt {cost:?}: {}, after {:?}, {}",
        if key.is_some() { "a key" } else { "refused" },
        start.elapsed(),
        peak_memory()
    );
}

const SEED: &str = "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553
                    1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04";

/// The four test cases of EIP-2333, and the one with intermediate values.
#[test]
fn eip2333() {
    let cases = [
        (
            SEED,
            "6083874454709270928345386274498605044986640685124978867557563392430687146096",
            0,
            "20397789859736650942317412262472558107875392172444076792671091975210932703118",
        ),
        (
            "3141592653589793238462643383279502884197169399375105820974944592",
            "29757020647961307431480504535336562678282505419141012933316116377660817309383",
            3141592653,
            "25457201688850691947727629385191704516744796114925897962676248250929345014287",
        ),
        (
            "0099FF991111002299DD7744EE3355BBDD8844115566CC55663355668888CC00",
            "27580842291869792442942448775674722299803720648445448686099262467207037398656",
            4294967295,
            "29358610794459428860402234341874281240803786294062035874021252734817515685787",
        ),
        (
            "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3",
            "19022158461524446591288038168518313374041767046816487870552872741050760015818",
            42,
            "31372231650479070279774297061823572166496564838472787488249775572789064611981",
        ),
    ];
    for (seed, master, index, child) in cases {
        let key = master_key(&bytes(seed)).unwrap();
        assert_eq!(key, decimal(master));
        assert_eq!(child_key(&key, index).unwrap(), decimal(child));
    }
    let root = "dd635d27d1d52b9a49df9e5c0c622360a4dd17cba7db4e89bce3cb048fb721a5";
    let master = master_key(&bytes(SEED)).unwrap();
    assert_eq!(lamport_root(&master, 0), fixed(root));
    assert_eq!(master_key(&[7; 31]), None);
}

#[test]
fn reduces_wide_numbers() {
    let order = "73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001";
    let mut wide = [0u8; 48];
    wide[16..].copy_from_slice(&bytes(order));
    assert_eq!(reduce(&wide), [0; 32]);
    wide[47] = 8;
    assert_eq!(reduce(&wide), decimal("7"));
    // 2^384 - 1, by Python.
    let right = "2dbeaf1fd4843acb7abbe5687369510a9277efb8ac0a600dcf2ab21bf81f712c";
    assert_eq!(reduce(&[0xff; 48]), fixed(right));
}

#[test]
fn eip2334() {
    assert_eq!(Path::signing(7).text(), "m/12381/3600/7/0/0");
    assert_eq!(Path::withdrawal(7).text(), "m/12381/3600/7/0");
    let text = "m/12381/60/3141592653/589793238";
    let path = Path::parse(text).unwrap();
    assert_eq!(path.levels, [12381, 60, 3141592653, 589793238]);
    assert_eq!(path.text(), text);
    let wrong = [
        "",
        "m",
        "m/",
        "/12381/3600/0/0",
        "12381/3600/0/0",
        "m/12381/3600/0",
        "m/12381/3600/0/0/",
        "m/12381//0/0",
        "m/44/3600/0/0",
        "m/12381/3600/0'/0",
        "m/12381/3600/+1/0",
        "m/12381/3600/4294967296/0",
        "m/12381/3600/0/m",
    ];
    for text in wrong {
        assert_eq!(Path::parse(text), None, "{text}");
    }
    // The signing key is the first child of the withdrawal key.
    let seed = bytes(SEED);
    let withdrawal = key_at(&seed, &Path::withdrawal(3)).unwrap();
    let signing = key_at(&seed, &Path::signing(3)).unwrap();
    assert_eq!(child_key(&withdrawal, 0), Some(signing));
}

/// The password of EIP-2335's examples, in mathematical letters.
const PASSWORD: &str = "𝔱𝔢𝔰𝔱𝔭𝔞𝔰𝔰𝔴𝔬𝔯𝔡🔑";
const HELD: &str = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f";

const WITH_SCRYPT: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "scrypt",
            "params": {
                "dklen": 32,
                "n": 262144,
                "p": 1,
                "r": 8,
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "d2217fe5f3e9a1e34581ef8a78f7c9928e436d36dacc5e846690a5581e8ea484"
        },
        "cipher": {
            "function": "aes-128-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "06ae90d55fe0a6e9c5c3bc5b170827b2e5cce3929ed3f116c2811e6366dfe20f"
        }
    },
    "description": "This is a test keystore that uses scrypt to secure the secret.",
    "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    "path": "m/12381/60/3141592653/589793238",
    "uuid": "1d85ae20-35c5-4611-98e8-aa14a633906f",
    "version": 4
}"#;

const WITH_PBKDF2: &str = r#"{
    "crypto": {
        "kdf": {
            "function": "pbkdf2",
            "params": {
                "dklen": 32,
                "c": 262144,
                "prf": "hmac-sha256",
                "salt": "d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3"
            },
            "message": ""
        },
        "checksum": {
            "function": "sha256",
            "params": {},
            "message": "8a9f5d9912ed7e75ea794bc5a89bca5f193721d30868ade6f73043c6ea6febf1"
        },
        "cipher": {
            "function": "aes-128-ctr",
            "params": {
                "iv": "264daa3f303d7259501c93d997d84fe6"
            },
            "message": "cee03fde2af33149775b7223e7845e4fb2c8ae1792e5f99fe9ecf474cc8c16ad"
        }
    },
    "description": "This is a test keystore that uses PBKDF2 to secure the secret.",
    "pubkey": "9612d7a727c9d0a22e185a1c768478dfe919cada9266988cb32359c11f2b7b27f4ae4040902382ae2910c15e2b420d07",
    "path": "m/12381/60/0/0",
    "uuid": "64625def-3331-4eea-ab6f-782f3ed16a83",
    "version": 4
}"#;

#[test]
fn eip2335() {
    for text in [WITH_SCRYPT, WITH_PBKDF2] {
        let store = Keystore::from_json(text.as_bytes()).unwrap();
        assert_eq!(store.open(PASSWORD).unwrap(), bytes(HELD));
        assert_eq!(store.open_key(PASSWORD).unwrap(), fixed(HELD));
        assert_eq!(store.open("testpassword"), Err(BadKeystore::Password));
        // It comes out as it was written, but for the spaces.
        let tight = text
            .replace(['\n'], "")
            .replace("  ", "")
            .replace("\": ", "\":");
        assert_eq!(store.to_json(), tight);
        // Another public key.
        let mut other = store.clone();
        other.pubkey = Some([7; 48]);
        assert_eq!(other.open_key(PASSWORD), Err(BadKeystore::Key));
        other.pubkey = None;
        assert_eq!(other.open_key(PASSWORD).unwrap(), fixed(HELD));
    }
}

#[test]
fn seals_and_opens() {
    let random = Random {
        salt: [1; 32],
        start: [0xff; 16],
        uuid: [0xab; 16],
    };
    let cost = Cost { n: 16, r: 8, p: 1 };
    let pbkdf2 = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![5; 32],
    };
    let secret = key_at(&bytes(SEED), &Path::signing(0)).unwrap();
    let path = Path::signing(0).text();
    let stores = [
        Keystore::seal(&secret, "a \"b\"", &path, cost, &random).unwrap(),
        Keystore::seal_with(&secret, "a \"b\"", &path, pbkdf2, &random).unwrap(),
    ];
    for store in stores {
        assert_eq!(store.uuid, "abababab-abab-4bab-abab-abababababab");
        let again = Keystore::from_json(store.to_json().as_bytes()).unwrap();
        assert_eq!(again, store);
        // Control codes don't count.
        assert_eq!(again.open_key("a \"\u{7f}b\"\n").unwrap(), secret);
        assert_eq!(again.open_key("a b"), Err(BadKeystore::Password));
    }
    let empty = Keystore::seal(&secret, "\n", &path, cost, &random);
    assert_eq!(empty, Err(BadKeystore::Password));
    let zero = Keystore::seal(&[0; 32], "a", &path, cost, &random);
    assert_eq!(zero, Err(BadKeystore::Key));
}

#[test]
fn refuses_bad_files() {
    let cases = [
        ("\"version\": 4", "\"version\": 3", BadKeystore::Version),
        ("\"version\": 4", "\"version\": \"4\"", BadKeystore::Version),
        ("\"version\": 4", "\"other\": 4", BadKeystore::Format),
        ("\"scrypt\"", "\"argon2\"", BadKeystore::Function),
        ("\"sha256\"", "\"keccak\"", BadKeystore::Function),
        ("aes-128-ctr", "aes-256-ctr", BadKeystore::Function),
        ("\"dklen\": 32", "\"dklen\": 16", BadKeystore::Cost),
        ("\"n\": 262144", "\"n\": 4294967296", BadKeystore::Format),
        ("\"n\": 262144", "\"n\": 2.5", BadKeystore::Format),
        ("\"n\": 262144", "\"n\": -1", BadKeystore::Format),
        ("\"iv\": \"26", "\"iv\": \"", BadKeystore::Format),
        ("\"message\": \"d2", "\"message\": \"", BadKeystore::Format),
        (
            "\"message\": \"\"",
            "\"message\": \"00\"",
            BadKeystore::Format,
        ),
        ("\"pubkey\": \"96", "\"pubkey\": \"", BadKeystore::Format),
        ("\"salt\": \"d", "\"salt\": \"x", BadKeystore::Format),
        ("}", "", BadKeystore::Json),
    ];
    for (from, to, error) in cases {
        assert!(WITH_SCRYPT.contains(from));
        let text = WITH_SCRYPT.replacen(from, to, 1);
        assert_eq!(Keystore::from_json(text.as_bytes()), Err(error), "{to}");
    }
    let no_rounds = WITH_PBKDF2.replace("\"c\": 262144", "\"c\": 0");
    let store = Keystore::from_json(no_rounds.as_bytes()).unwrap();
    assert_eq!(store.open(PASSWORD), Err(BadKeystore::Cost));
    let too_large = WITH_SCRYPT.replace("\"n\": 262144", "\"n\": 2147483648");
    let store = Keystore::from_json(too_large.as_bytes()).unwrap();
    assert_eq!(store.open(PASSWORD), Err(BadKeystore::Cost));
    // Prysm wrote files without a path.
    let no_path = WITH_SCRYPT.replace("\"path\"", "\"way\"");
    assert_eq!(Keystore::from_json(no_path.as_bytes()).unwrap().path, "");
}

#[test]
fn passwords() {
    assert_eq!(
        normalize(PASSWORD),
        bytes("7465737470617373776f7264f09f9491")
    );
    assert_eq!(normalize("a\u{0}\u{1f} \u{7f}\u{80}\u{9f}\u{a0}b"), b"a  b");
    // One accent in the letter and one after it, in either order.
    assert_eq!(normalize("\u{1e69}"), "s\u{323}\u{307}".as_bytes());
    assert_eq!(normalize("s\u{307}\u{323}"), "s\u{323}\u{307}".as_bytes());
    // Korean, with and without a last consonant.
    let parts = "\u{1112}\u{1161}\u{11ab}\u{1100}\u{116e}";
    assert_eq!(normalize("\u{d55c}\u{ad6c}"), parts.as_bytes());
}

/// Marks of classes 230 and 220 in turns: those of 220 go first, and each class keeps its
/// order. The acute and the grave accent above are both of 230, the dot and the ring below
/// of 220.
fn mixed_marks(count: usize) -> (String, String) {
    let (above, below) = (['\u{301}', '\u{300}'], ['\u{323}', '\u{325}']);
    let mut marks = String::from("a");
    let mut first = String::from("a");
    let mut second = String::new();
    for i in 0..count {
        marks.push(above[i % 2]);
        marks.push(below[i % 2]);
        first.push(below[i % 2]);
        second.push(above[i % 2]);
    }
    marks.push('b');
    first.push_str(&second);
    first.push('b');
    (marks, first)
}

#[test]
fn long_runs_of_marks() {
    for count in [1, 2, 3, 1000] {
        let (marks, ordered) = mixed_marks(count);
        assert_eq!(normalize(&marks), ordered.as_bytes());
    }
    // Two runs, apart.
    let (marks, ordered) = mixed_marks(5);
    let both = format!("{marks}{marks}");
    assert_eq!(normalize(&both), format!("{ordered}{ordered}").as_bytes());
}

/// How long a password of `MARKS` marks takes:
/// `cargo test --release -p keystore --lib marks_time -- --ignored --nocapture`.
#[test]
#[ignore = "takes time"]
fn marks_time() {
    let count = std::env::var("MARKS").map_or(100_000, |count| count.parse().unwrap());
    let (marks, ordered) = mixed_marks(count / 2);
    let start = std::time::Instant::now();
    let normal = normalize(&marks);
    println!("{} bytes of marks: {:?}", marks.len(), start.elapsed());
    assert_eq!(normal, ordered.as_bytes());
}

/// Made-up secrets of a test, never those of a real key.
fn pq_secrets() -> PqSecrets {
    PqSecrets {
        key_seed: [0x31; 32],
        vrf_seed: [0x32; 32],
        public_key: [0x33; 40],
        vrf_root: [0x34; 40],
    }
}

#[test]
fn post_quantum_keys_are_sealed_and_opened() {
    let random = Random {
        salt: [1; 32],
        start: [0xff; 16],
        uuid: [0xab; 16],
    };
    let pbkdf2 = Derivation::Pbkdf2 {
        rounds: 2,
        salt: vec![5; 32],
    };
    let secrets = pq_secrets();
    let cost = Cost { n: 16, r: 8, p: 1 };
    let stores = [
        Keystore::seal_pq(&secrets, "pass word", cost, &random).unwrap(),
        Keystore::seal_pq_with(&secrets, "pass word", pbkdf2, &random).unwrap(),
    ];
    for store in stores {
        let name = pq_name(&secrets.public_key);
        assert!(is_pq(&name) && store.pubkey == Some(name));
        let text = store.to_json();
        assert!(text.contains("leanXMSS"));
        let again = Keystore::from_json(text.as_bytes()).unwrap();
        assert_eq!(again, store);
        assert!(again.open_pq("pass word").unwrap() == secrets);
        assert_eq!(again.open_pq("pass").err(), Some(BadKeystore::Password));
        // It isn't a BLS key, and holds only what the checksum covers.
        assert_eq!(again.open_key("pass word"), Err(BadKeystore::Key));
        let mut other = again.clone();
        other.pubkey = Some(pq_name(&[0x35; 40]));
        assert_eq!(other.open_pq("pass word").err(), Some(BadKeystore::Key));
        other.pubkey = None;
        assert_eq!(other.open_pq("pass word").err(), Some(BadKeystore::Key));
        let mut changed = again.clone();
        changed.message[70] ^= 1;
        assert_eq!(
            changed.open_pq("pass word").err(),
            Some(BadKeystore::Password)
        );
    }
    // A BLS keystore holds no post-quantum keys.
    let secret = key_at(&bytes(SEED), &Path::signing(0)).unwrap();
    let path = Path::signing(0).text();
    let bls = Keystore::seal(&secret, "pass word", &path, cost, &random).unwrap();
    assert!(!is_pq(&bls.pubkey.unwrap()));
    assert_eq!(bls.open_pq("pass word").err(), Some(BadKeystore::Key));
}
