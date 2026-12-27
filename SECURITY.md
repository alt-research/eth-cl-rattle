# Security

This is research. Nobody else has audited it, also not its [releases](docs/RELEASES.md). The
project [went through it itself](docs/REVIEW.md) in December 2026. Fixes go into `main`, and from
there into the next release, but not into older ones. Please don't run a validator with it that
is worth anything.

## Report a problem

Please use GitHub's
[private vulnerability reporting](https://github.com/alt-research/eth-cl-rattle/security/advisories/new)
and not a public issue. Say which commit it is about, and add the block, message or
test that shows it.

Reports are handled as time allows. Problems are fixed on `main`, and you get credit in
the advisory, unless you would rather not be named. If the same block or message could also
split or stop another client, please tell the Ethereum Foundation's
[bug bounty program](https://ethereum.org/en/bug-bounty/) first.

## What counts

- A block or state that is called valid although the consensus specs refuse it, or the
  other way around.
- A head, or a final block, that differs from the one that the specs choose.
- A message that is accepted, ignored or rejected wrongly.
- A wrong signature or KZG proof that is accepted.
- Any input from the network or a file that makes a program panic, run out of stack, or
  take far more time or memory than it should.
- A message that slashing protection lets a validator sign although it can be slashed for it.
- Undefined behavior in a program that was built with proofs, or a proof that passes
  and shouldn't. If the cause is in Rattle or AnTT, please report it
  [there](https://github.com/anthropics/rattle) too.

## What doesn't count

- Side channels. Nothing here runs in constant time, as the
  [README](README.md#security) says.
- What is listed as [not in the core](README.md#what-is-in-the-core), and the
  [known weak spots](SOUNDNESS.md#known-weak-spots).
- Input that only the person who runs the program can choose, such as a file with a
  network's settings.
