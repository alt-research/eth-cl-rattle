# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). No code comes from another client. This page lists what else went
into them.

| What | From | License |
|---|---|---|
| The rules, in all crates | [Consensus specs](https://github.com/ethereum/consensus-specs/tree/v1.7.2) v1.7.2 and [EIPs](https://github.com/ethereum/EIPs) | CC0 |
| The rules of leanXMSS, in `crates/xmss` | [lean-xmss](https://github.com/ethereum/lean-xmss) | Apache-2.0 |
| Keys, signatures and secrets for tests, `signatures.txt` and `keys.txt` in `crates/xmss/src`, `crates/vrf/src/vrf.txt` and `crates/validator_core/src/signatures.txt` | Made with the consensus specs' code and [py-lean-pq](https://github.com/leanEthereum/leanVM/tree/main/bindings/python) 0.26.0, which the consensus specs use | MIT or Apache-2.0 |
| The rules of cells and KZG proofs, in `crates/kzg` | The same, and the [cryptography specs](https://github.com/ethereum/cryptography-specs) | CC0 |
| The trusted setup, `crates/kzg/trusted_setup_4096.json`, unchanged | The [KZG ceremony](https://github.com/ethereum/kzg-ceremony), as in the consensus specs | CC0 |
| The map to the curve's second group and its isogeny, in `crates/bls` | [RFC 9380](https://www.rfc-editor.org/rfc/rfc9380), sections 8.8 and E.3 | The [IETF Trust's terms](https://trustee.ietf.org/license-info/) |
| How characters decompose, `crates/keystore/src/nfkd_tables.rs` | The [Unicode Character Database](https://www.unicode.org/Public/17.0.0/ucd/), version 17.0.0 | [Unicode License v3](crates/keystore/LICENSE-UNICODE) |
| Test messages in hex, in `crates/snappy/tests` and `crates/reqresp/tests` | [Lodestar](https://github.com/ChainSafe/lodestar), `packages/reqresp/test`, and [Lighthouse](https://github.com/sigp/lighthouse), `beacon_node/lighthouse_network/src/rpc` | Apache-2.0 |
| The rules of the framing format, in `crates/snappy` | [google/snappy](https://github.com/google/snappy), `framing_format.txt` | BSD-3-Clause |
| Known checksums, in `crates/snappy/tests` | [RFC 3720](https://www.rfc-editor.org/rfc/rfc3720), B.4 | The [IETF Trust's terms](https://trustee.ietf.org/license-info/) |
| The examples of `SignedBuilderRequestAuth`, `BuilderPreferences` and `BuilderPreferencesRequest` in JSON and SSZ, and the table of default auth data, in `crates/builder/src/tests.rs` | The [builder specs](https://github.com/ethereum/builder-specs/tree/441cb56362034022ca50d5f38104f004af250171), `examples/gloas` and `specs/gloas/validator.md` | CC0 |
| A registration of a post-quantum key, `crates/validator_core/src/registration.txt`, for a test | [sys-asm](https://github.com/ethereum/sys-asm), the tests of the contracts of EIP-8483 | MIT |
| 46 calls of the Engine API, `crates/engine/src/fixtures.jsonl`, for its tests | The [execution specs](https://github.com/ethereum/execution-specs), release tests-hegota-devnet@v0.1.0 | CC0 |

`crates/bls/tools/constants.py` derives the other constants of the curve from its
parameter, and checks them.

## Libraries

| Library | Used for | License |
|---|---|---|
| [discv5-rattle](https://github.com/jiayaoqijia/discv5-rattle) | Finding nodes | GPL-3.0-only |
| [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle) | Talking to nodes | GPL-3.0-only |
| [quic-rattle](https://github.com/jiayaoqijia/quic-rattle) | Talking to nodes over QUIC | GPL-3.0-only |
| [tls-rattle](https://github.com/jiayaoqijia/tls-rattle) | TLS 1.3 and the checks of certificates, for HTTPS and QUIC | GPL-3.0-only |

They are written in Rattle. quic-rattle and tls-rattle name what went into them in their own
THIRD_PARTY.md.

## Not in this repository

- **Test vectors.** [docs/TESTS.md](docs/TESTS.md) says where each set is from. You
  download them yourself, and they keep their own licenses.
- **Other clients.** [docs/CLIENTS.md](docs/CLIENTS.md) says what was learned from them.
- **Rattle**, with its standard library, which ends up in the programs that you build.
  It is under the
  [Apache License 2.0](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/LICENSE).
