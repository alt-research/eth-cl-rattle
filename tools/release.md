# eth-cl-rattle v@VERSION@ for x86-64 Linux

`beacon` is a node of Ethereum's consensus layer, and `validator` a validator client. This is a
research project that nobody has audited. Don't run validators with it on a network where they
are worth anything.

Both programs were built with proofs that they have no undefined behavior and never panic,
whatever they are given. The proofs don't say that they follow Ethereum's rules. That is
tested. They are static, and need nothing else but Linux.

To join a network with an execution client such as eth-rattle or geth:

```sh
./beacon node --config config.yaml --data-dir data \
    --checkpoint-sync-url http://127.0.0.1:5052 --bootnodes enr:... \
    --trusted-setup trusted_setup_4096.json \
    --execution-endpoint http://127.0.0.1:8551 --execution-jwt-secret jwt.hex
```

`./beacon` and `./validator` without a command say what else they can do.

The source is https://github.com/alt-research/eth-cl-rattle/tree/@COMMIT@, with the libraries and
their commits in its MODULE.bazel. docs/RELEASES.md there says how to build the same files and
check the proofs. The license is in LICENSE. THIRD_PARTY.md and `licenses` have those of
what else is in the programs.
