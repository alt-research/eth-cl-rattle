# keystore

What a validator client needs beside the consensus rules: its keys, and what they have to
do and when. The code is written anew from the EIPs, the RFCs and NIST's standards, and it
learns from all the clients, as [listed below](#what-was-learned-from-whom).

> [!WARNING]
> Nobody has audited this. Never keep real keys with it.

| Module | What it does | From |
|---|---|---|
| `hmac` | HMAC-SHA256, PBKDF2, HKDF | RFC 2104, 8018 and 5869 |
| `scrypt` | scrypt | RFC 7914 |
| `aes` | AES-128 in counter mode | FIPS 197, NIST SP 800-38A |
| `password` | The form of a password that counts: NFKD, without control codes | EIP-2335, Unicode 17.0.0 |
| `keystore` | Reads, opens, makes and writes keystores of version 4 | EIP-2335 |
| `post_quantum` | Keystores of a validator's seeds from Izar on, that of its leanXMSS key and that of its tree of secrets for RANDAO, with the public key and the root, which take hours to make again. It names the key as deposits do, with 8 zero bytes first. | EIP-2335, the Izar validator guide |
| `path` | Paths such as `m/12381/3600/0/0/0` | EIP-2334 |
| `derive` | Keys from a seed. The curve's scalars are those of `crates/bls`. | EIP-2333 |
| `duties` | Who proposes, votes, or is in a sync or payload committee, and which block fixed that. The rules are those of `crates/transition`. | The validator guides of the consensus specs, up to Gloas |

The crate has no source of randomness. Whoever makes a keystore brings the salt, the start
of the counter and the UUID, and must never use them twice.

## What is proved

Rattle proves that no function here has undefined behavior, panics or runs forever, for
any input: any file, password, path, seed or state. The proof is about how the code runs,
**not about its results**, and it doesn't cover running out of memory. So that a file can't
ask for too much, scrypt takes at most 1 GiB of memory, fills it at most four times and
mixes at most 16 MiB of parts, and PBKDF2 does at most 80,000,000 rounds.

On x86-64 Linux, set up as the [README](../../README.md#checking-the-proofs) says:

```sh
bazel build //crates/keystore/...
```

It fails unless every proof checks.

## What is tested

That the results are right is tested, not proved. The examples of the standards need
nothing else:

```sh
cargo test --release -p keystore
cargo test --release -p keystore --lib -- --ignored    # one example needs 1 GiB
```

They are those of FIPS 197, SP 800-38A, RFC 4231, RFC 5869, RFC 7914, EIP-2333 and EIP-2335.
Wrong files, paths and passwords have to be refused.
A keystore of post-quantum seeds is read back as it was written, opens only with its
password, and is refused if a byte of what it holds or the key it names is changed, or if it
is opened as a BLS key. Nothing compares them with another program's yet.

The tests below compare with other programs. Without its variables, each does nothing and
says so. The results are of December 21, 2026:

| Compared with | What was the same |
|---|---|
| OpenSSL 3 | 300 codes of HMAC, 300 keys of PBKDF2 and 300 of scrypt, for random inputs |
| Unicode's `NormalizationTest.txt` | 20,034 lines, each in five forms, and 1,094,978 other characters, which stay as they are |
| Keystores of ethereum-package | 128 files (PBKDF2) opened with their passwords and refused with others. Each key comes from the network's seed. |
| Keystores of Lighthouse | 6 files (scrypt) opened, whose keys are at their paths from the seed |
| Lighthouse, reading ours | 4 files opened, 2 with scrypt and 2 with PBKDF2, under a password that isn't in its normal form |
| Duties of Lighthouse | 69 states of two networks, with 468 dependent roots. [Below](#duties) are the counts. |

### OpenSSL and Unicode

`oracle.py` needs a Python whose `hashlib` has `scrypt`. Its output is always the same.

```sh
crates/keystore/tools/oracle.py 300 > oracle.txt
curl -O https://www.unicode.org/Public/17.0.0/ucd/NormalizationTest.txt
ORACLE=$PWD/oracle.txt NORMALIZATION=$PWD/NormalizationTest.txt \
    cargo test --release -p keystore --test files -- --nocapture
```

### Keystores

All of these come from the words that [ethereum-package][] uses for its networks, which
are public. `SEED` is what BIP-39 makes of them:

```sh
WORDS="giant issue aisle success illegal bike spike question tent bar rely arctic volcano long crawl hungry vocal artwork sniff fantasy very lucky have athlete"
export SEED=$(python3 -c 'import hashlib, sys; print(hashlib.pbkdf2_hmac("sha512", sys.argv[1].encode(), b"mnemonic", 2048).hex())' "$WORDS")
```

**ethereum-package** makes the keys of a network. While one [runs](#duties):

```sh
kurtosis files download duties 1-lighthouse-geth-0-127 keys-1
NETWORK_KEYS=$PWD/keys-1 cargo test --release -p keystore --test files network -- --nocapture
```

**Lighthouse** makes keystores:

```sh
mkdir work && printf %s "$WORDS" > work/words
lighthouse() { docker run --rm -u $(id -u):$(id -g) -v $PWD/work:/work sigp/lighthouse:v8.4.0-rc.2 lighthouse "$@"; }
lighthouse validator_manager create --network mainnet --datadir /work/data --count 6 --first-index 3 \
    --mnemonic-path /work/words --output-path /work/out \
    --eth1-withdrawal-address 0x0000000000000000000000000000000000000001
LIGHTHOUSE_KEYS=$PWD/work/out/validators.json \
    cargo test --release -p keystore --test files lighthouse -- --nocapture
```

It also **opens those that are written here**, and has to say `Successfully imported 4
validators`:

```sh
mkdir work/written && printf %s "Übung für ﬁve 𝔨eys 한글" > work/password
WRITE_KEYS=$PWD/work/written cargo test --release -p keystore --test files written
lighthouse account validator import --network mainnet --datadir /work/import \
    --directory /work/written --reuse-password --password-file /work/password
```

The test `deposit` takes the files of a deposit CLI, with `DEPOSIT_KEYS=FOLDER` and
`PASSWORD`. That hasn't been done yet.

### Duties

`tools/record_duties.py` takes states from a node of a running network, with its answers at
`/eth/v1/validator/duties` for the epochs around each. The networks are those of
[ethereum-package][] with the settings in [tools/networks](tools/networks). `minimal.yaml`
goes from Electra through Fulu to Gloas, and `mainnet.yaml` from Fulu to Gloas:

```sh
kurtosis run --enclave duties --args-file crates/keystore/tools/networks/minimal.yaml \
    github.com/ethpandaops/ethereum-package
crates/keystore/tools/record_duties.py $(kurtosis port print duties cl-1-lighthouse-geth http) \
    duties-minimal 17    # for mainnet.yaml 4: the last epoch
kurtosis files download duties el_cl_genesis_data genesis
kurtosis enclave rm -f duties
DUTIES=$PWD/duties-minimal CONFIG=$PWD/genesis/config.yaml \
    cargo test --release -p keystore --test duties -- --nocapture
```

Of 69 states, all answers that both gave were the same. Each asks for all 256 validators:

| Duty | Minimal preset: 54 states, Electra to Gloas | Mainnet preset: 15 states, Fulu and Gloas |
|---|---|---|
| Attesters | 159 answers with 40,704 duties | 42 answers with 10,752 duties |
| Proposers | 99 answers with 792 duties | 30 answers with 960 duties |
| Sync committees | 153 answers with 4,860 duties | 42 answers with 10,752 duties |
| Sync committees of the next period | 54 answers with 1,668 duties | 15 answers with 3,840 duties |
| Payload committees | 105 answers with 10,734 duties | 33 answers with 8,448 duties |
| Dependent roots | 363 | 105 |

The proposers are the same in the API's versions 1 and 2, and count once here. The
dependent roots are those of attesters, of payload committees, and of proposers in version
2. The node was Lighthouse v8.4.0-rc.2. It also answers what one state doesn't hold, where
this crate says no: proposers of the epoch before, or before Fulu of the next one, sync
committees of the period before, and in Fulu the payload committees of the first epoch of
Gloas. Heze has not been compared.

## What was learned from whom

Ideas only. The commits are those that were read.

| From | What |
|---|---|
| [Lighthouse](https://github.com/sigp/lighthouse) `57c2abc` | To limit the cost that a file asks for before doing any work, with the same 80,000,000 rounds. That the proposers of Fulu's first epoch depend on the block right before it, which the text of the Beacon API leaves out. |
| [Grandine](https://github.com/grandinetech/grandine) `3e3cf5f` | That all 128 bits of the counter count, as NIST says |
| [Teku](https://github.com/Consensys/teku) `019ea0b` | The RFC's rule that scrypt's `n` has to be below 65,536 if `r` is 1 |
| [Nimbus](https://github.com/status-im/nimbus-eth2) `51b25eb` | That a derived key may be longer than the 32 bytes that count |
| [Prysm](https://github.com/OffchainLabs/prysm) `b469a26` | That there are files without a path, and that the payload committees of the first epoch of Gloas depend on the block right before it |
| [Lodestar](https://github.com/ChainSafe/lodestar) `02a513b` | That a validator client needs its upcoming proposals, to announce its preferences in Gloas |

## What is missing

- Secrets aren't wiped from memory after use.
- Words (BIP-39) aren't turned into a seed, which takes HMAC-SHA512.
- Characters that Unicode adds after 17.0.0 stay as they are in a password.
- The validator client itself is [bin/validator](../../bin/validator).

## License

As the rest of the repository, except for the data in `src/nfkd_tables.rs`. It is from the
Unicode Character Database, under the [Unicode License v3](LICENSE-UNICODE), and
`tools/nfkd_tables.py` makes it from `UnicodeData.txt`.

[ethereum-package]: https://github.com/ethpandaops/ethereum-package
