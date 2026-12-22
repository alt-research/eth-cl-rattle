# engine

The consensus layer's side of the Engine API, up to Gloas. It writes the calls and reads the answers, and the program that
uses it sends them. The code is written anew from the
[Engine API's specs](https://github.com/ethereum/execution-apis/tree/main/src/engine).

| Call | Function | Versions |
|---|---|---|
| `engine_newPayload` | `new_payload`, `read_payload_status` | 1 to 5, Bellatrix to Heze |
| `engine_forkchoiceUpdated` | `forkchoice_updated`, `read_forkchoice_status` | 1 to 4 |
| The same with payload attributes | `forkchoice_updated_with`, `read_forkchoice_answer` | 1 to 4 |
| The same with the columns that the node keeps, which version 4 can have | `forkchoice_call` | 4 |
| `engine_getPayload` | `get_payload`, `read_built_payload` | 1 to 6 |
| `engine_getBlobs` | `get_blobs`, `read_blobs` | 2, from Fulu on |
| `engine_exchangeCapabilities` | `exchange_capabilities` | |
| The token that each call needs | `token` | |

What a payload from `engine_getPayload` has to fulfil here:

- Everything that its version has is there and has the right form. Members that the version
  doesn't have are ignored: geth, for one, writes some as `null`.
- There are as many commitments as blobs, and one proof for each blob until Electra, or 128 from
  Fulu on (EIP-7594). Whether the proofs are right is up to
  [`produce::is_bundle_proved`](../produce).
- `shouldOverrideBuilder` may be missing, which counts as no.

[`produce`](../produce) uses this to make blocks, and its README says how the payloads of
eth-rattle and geth were tested, and what other clients do.

## What is proved

Rattle proves that no function here has undefined behavior, panics or runs forever, for
any input. The proof is about how the code runs, **not about its results**. On x86-64 Linux,
`bazel build //crates/engine` fails unless every proof checks.
