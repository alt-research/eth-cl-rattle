#!/usr/bin/env python3
"""Breaks the code one way at a time, and shows that the proofs refuse each fault.

    tools/break_proofs.py FOLDER [PACKAGE...]

copies the repository to FOLDER, which has to be beside this one, where the copy finds
Rattle. There it makes each change below, asks Rattle for the goals that are left open, and
takes the change back. Each fault could make the program panic or run forever, so each has
to leave a goal open. That the build just fails isn't enough. The harmless changes at the
end look alike, but another check makes up for them, so they have to be accepted.

PACKAGE is one such as `kzg` or `beacon`. Without any, all are tried, in about fifteen
minutes. `BAZEL` can name another program than `bazel`.
"""

import os
import re
import subprocess
import sys

# The package, the file, what goes wrong, and what is replaced by what.
FAULTS = [
    ("snappy", "decompress.rs", "a slice past the end", [("if last >= rest.len() {", "if last > rest.len() {")]),
    ("snappy", "decompress.rs", "an underflow", [("if offset == 0 || offset > out.len() {", "if offset == 0 {")]),
    ("ssz_read", "bits.rs", "a shift by too much", [
        ("while top < 7 && last >> (top + 1) != 0 {", "while top < 8 && last >> (top + 1) != 0 {")]),
    ("ssz_read", "bits.rs", "an overflow", [("before.len().checked_mul(8)", "Some(before.len() * 8)")]),
    ("hashes", "keccak.rs", "an index past the end", [("        if w == RATE / 8 {\n            return;\n        }\n", "")]),
    ("hashes", "keccak.rs", "a loop without an end", [("        rest = &rest[RATE..];\n", "")]),
    ("hashes", "wide.rs", "an underflow", [
        ("x >> by | x << 32u32.wrapping_sub(by)", "x >> by | x << (32 - by)")]),
    ("hashes", "wide.rs", "an index past the end", [
        ("        while lane < 8 {\n            let block = &blocks[lane];", "        while lane <= 8 {\n            let block = &blocks[lane];")]),
    ("ssz", "tree.rs", "an overflow", [
        ("let left = parent.saturating_mul(2);", "let left = parent * 2;")]),
    ("ssz", "tree.rs", "a loop without an end", [
        ("            width = above;\n            height += 1;", "            width = above;")]),
    ("ssz", "tree.rs", "an index past the end", [
        ("if kept == 0 || changed[kept - 1] != parent {", "if changed[kept - 1] != parent {")]),
    ("ssz", "pages.rs", "a shift by too much", [("1usize.wrapping_shl(shift)", "1usize << shift")]),
    ("ssz", "pages.rs", "an overflow", [("self.length.saturating_add(1)", "self.length + 1")]),
    ("types", "lists.rs", "an index past the end", [
        ("if count == 0 || self.stale[count - 1] != chunk {", "if self.stale[count - 1] != chunk {")]),
    ("types", "lists.rs", "a loop without an end", [
        ("        chunks.push(chunk(s, some));\n        rest = after;", "        chunks.push(chunk(s, some));")]),
    ("types", "lists.rs", "an underflow", [
        ("if let Some(end) = self.items.len().checked_sub(1) {\n            self.touch(end);\n        }",
         "self.touch(self.items.len() - 1);")]),
    ("types", "lists.rs", "a shift by too much", [
        ("width.checked_add(1usize.checked_shl(found as u32)?)?", "width.checked_add(1usize << found)?")]),
    ("transition", "shuffle.rs", "a loop without an end", [
        ("            bucket = bucket.saturating_add(8);\n", "")]),
    ("bls", "signatures.rs", "an index past the end", [
        ("    while group < counts.len() {\n        let mut point", "    while group <= counts.len() {\n        let mut point")]),
    ("transition", "committees.rs", "an index past the end", [
        ("        if let Some(kept) = self.key_sums.get_mut(place) {\n            *kept = Some(sum);\n        }",
         "        self.key_sums[place + 1] = Some(sum);")]),
    ("transition", "shared.rs", "an index past the end", [
        ("        let (known, key) = self.keys.entries().get(place)?;", "        let (known, key) = &self.keys.entries()[place];")]),
    ("transition", "shared.rs", "an index past the end", [
        ("                self.keys.insert(new[i], *key);", "                self.keys.insert(new[i + 1], *key);")]),
    ("transition", "shared.rs", "a loop without an end", [
        ("                pairs.push((*pubkey, *key));\n            }\n            i += 1;", "                pairs.push((*pubkey, *key));\n            }")]),
    ("transition", "shared.rs", "an index past the end", [
        ("            if let (Some(pubkey), Some(key)) = (pubkeys.get(i), keys.get(i)) {\n                pairs.push((*pubkey, *key));\n            }",
         "            pairs.push((pubkeys[i], keys[i]));")]),
    ("bls", "batch.rs", "an index past the end", [
        ("    while bucket < BUCKETS {\n        starts[bucket] = start;", "    while bucket <= BUCKETS {\n        starts[bucket] = start;")]),
    ("bls", "batch.rs", "a loop without an end", [
        ("            }\n        }\n        group += 1;\n", "            }\n        }\n")]),
    ("bls", "batch.rs", "a slice past the end", [
        ("blocks[lane][32..40].copy_from_slice(&number.to_be_bytes());", "blocks[lane][32..40 + round].copy_from_slice(&number.to_be_bytes());")]),
    ("transition", "attestations.rs", "a loop without an end", [
        ("                signed = signed.saturating_add(1);\n            }\n            i += 1;",
         "                signed = signed.saturating_add(1);\n            }")]),
    ("ssz", "proof.rs", "an index past the end", [("if index == 0 || branch.len() != depth_of(index) {", "if index == 0 {"),
        ("    while i < branch.len() {\n        node =", "    while i < depth_of(index) {\n        node =")]),
    ("ssz", "proof.rs", "an underflow", [("branch.len().checked_sub(depth_of(index))?", "branch.len() - depth_of(index)")]),
    ("ssz", "proof.rs", "a shift by too much", [("if depth > 63 || branch.len() != depth {", "if branch.len() != depth {")]),
    ("types", "lists.rs", "a division by zero", [
        ("    if size == 0 || size > 32 { 1 }", "    if size > 32 { 1 }")]),
    ("types", "lists.rs", "an overflow", [
        ("Some(T::fixed_size(s)?.saturating_mul(length as usize))", "Some(T::fixed_size(s)? * length as usize)")]),
    ("types", "codec.rs", "an index past the end", [
        ("if at > 32 - $size {", "if at > 33 - $size {")]),
    ("types", "codec.rs", "an index past the end", [
        ("if at < 32 {\n            chunk[at]", "if at <= 32 {\n            chunk[at]")]),
    ("types", "spec.rs", "an index past the end", [
        ("        while i < FORKS.len() {\n            if FORKS[i].name()", "        while i <= FORKS.len() {\n            if FORKS[i].name()")]),
    ("bls", "limbs.rs", "a slice past the end", [
        ("    if let Some(part) = bytes.get(start..end) {\n        for byte in part {\n            limb = limb << 8 | *byte as u64;\n        }\n    }",
         "    for byte in &bytes[start..end] {\n        limb = limb << 8 | *byte as u64;\n    }")]),
    ("bls", "msm.rs", "an index past the end", [("while at < end && end - at > 1 {", "while at < end {")]),
    ("bls", "msm.rs", "an underflow", [("if half == 0 {\n        return Vec::new();\n    }\n", "")]),
    ("bls", "invert.rs", "a loop without an end", [
        ("x.trailing_zeros().max(1).min(left)", "x.trailing_zeros().min(left)")]),
    ("bls", "invert.rs", "an underflow", [
        ("while top > 0 && (a[top] | b[top]) == 0 {", "while top < 6 && (a[top] | b[top]) == 0 {")]),
    ("bls", "field.rs", "an index past the end", [("let mut left = 16u32;", "let mut left = 17u32;")]),
    ("bls", "g1.rs", "an underflow", [("k.wrapping_sub(low as u128)", "(k - low as u128 - 1)")]),
    ("bls", "signatures.rs", "an index past the end", [
        ("if keys.is_empty() || keys.len() != messages.len() {", "if keys.is_empty() {"),
        ("while i < keys.len() && i < messages.len() {", "while i < keys.len() {")]),
    ("transition", "math.rs", "a division by zero", [("    a.checked_rem(b).unwrap_or(0)", "    a % b")]),
    ("transition", "math.rs", "a loop without an end", [("        bit >>= 1;", "        bit = bit >> 1 | 1;")]),
    ("transition", "withdrawals.rs", "an underflow", [
        ("balance = builder.balance.saturating_sub(expected.withdrawn(name)?)", "balance = builder.balance - expected.withdrawn(name)?")]),
    ("transition", "rewards.rs", "a division by zero", [
        ("saturating_sub(proposer_part) / delay.max(1)", "saturating_sub(proposer_part) / delay")]),
    ("table", "map.rs", "a division by zero", [(".checked_rem(count).unwrap_or(0)", " % count")]),
    ("table", "map.rs", "a loop without an end", [
        ("            place += 1;\n            let slot = self.slot_of(&key);", "            let slot = self.slot_of(&key);")]),
    ("payload_hash", "trie.rs", "a recursion without a visible end", [
        ("if items.is_empty() || depth > MOST_DIGITS {", "if items.is_empty() {")]),
    ("payload_hash", "trie.rs", "an index into an empty list", [
        ("if items.is_empty() || depth > MOST_DIGITS {", "if depth > MOST_DIGITS {")]),
    ("payload_hash", "trie.rs", "an index past the end", [("while i + 1 < digits.len() {", "while i < digits.len() {")]),
    ("kzg", "fft.rs", "an index past the end", [("while k < low.len() && k < high.len() {", "while k < low.len() {")]),
    ("kzg", "setup.rs", "an index into an empty list", [("if text.len() < 2 || text[0]", "if text[0]")]),
    ("kzg", "cells.rs", "an index past the end", [
        ("if proofs.len() != cell_indices.len() || proofs.len() != powers.len() {", "if proofs.len() != powers.len() {")]),
    ("sidecars", "checks.rs", "a division by zero", [
        ("slot.checked_div(s.slots_per_epoch).unwrap_or(0)", "slot / s.slots_per_epoch")]),
    ("sidecars", "checks.rs", "a loop without an end", [("        tries -= 1;\n", "")]),
    ("sidecars", "custody.rs", "a division by zero", [
        (".checked_div(s.balance_per_additional_custody_group)\n        .unwrap_or(0)", " / s.balance_per_additional_custody_group")]),
    ("sidecars", "custody.rs", "an overflow", [("total = total.saturating_add(*balance);", "total += *balance;")]),
    ("gossip", "signed.rs", "groups of no messages", [
        ("messages.chunks(GROUP)", "messages.chunks(GROUP.saturating_sub(messages.len()))")]),
    ("sidecars", "checks.rs", "groups of no columns", [
        ("sidecars.chunks(GROUP)", "sidecars.chunks(GROUP.saturating_sub(sidecars.len()))")]),
    ("deposits", "tree.rs", "an underflow", [
        ("index.checked_sub(first_kept(self.finalized_count, height))?", "index - first_kept(self.finalized_count, height)")]),
    ("deposits", "tree.rs", "a loop without an end", [
        ("        while height > 0 {\n            height -= 1;", "        while height > 0 {\n            height = height.max(2) - 1;")]),
    ("fork_choice", "blocks.rs", "an index past the end", [("    let mut i = 32;", "    let mut i = 33;")]),
    ("fork_choice", "attestations.rs", "an index past the end", [
        ("while i < ones.len() && k < others.len() {", "while i < ones.len() {")]),
    ("fork_choice", "head.rs", "a loop without an end", [
        ("        let mut place = count;\n        while place > 0 {\n            place -= 1;",
         "        let mut place = count;\n        while place > 0 {\n            place = place.max(2) - 1;")]),
    ("gossip", "payloads.rs", "an underflow", [("(limit / 1024).saturating_sub(1)", "limit / 1024 - 1")]),
    ("gossip", "operations.rs", "an underflow", [("    let mut i = 1;", "    let mut i = 0;")]),
    ("gossip", "seen.rs", "an index past the end", [
        ("if self.length != others.length || self.bits.len() != others.bits.len() {", "if self.length != others.length {"),
        ("while i < self.bits.len() && i < others.bits.len() {", "while i < self.bits.len() {")]),
    ("light", "client.rs", "a division by zero", [
        ("    divide(epoch_of(s, slot), s.epochs_per_sync_committee_period)", "    epoch_of(s, slot) / s.epochs_per_sync_committee_period")]),
    ("light", "collector.rs", "an index past the end", [
        ("let mut i = self.entries.len();", "let mut i = self.entries.len().saturating_add(1);")]),
    ("light", "places.rs", "an underflow", [("depth_of(index).saturating_sub(branch.len())", "depth_of(index) - branch.len()")]),
    ("gossip", "light.rs", "an overflow", [
        ("bits.count().saturating_mul(3) >= bits.len().saturating_mul(2)", "bits.count() * 3 >= bits.len() * 2")]),
    ("beacon_api", "light.rs", "an index past the end", [
        ("let Some(block) = root(id) else {", "let Some(block) = root(parts[6]) else {")]),
    ("beacon", "light.rs", "an index past the end", [
        ("    FORKS.get(byte as usize).copied()", "    Some(FORKS[byte as usize])")]),
    ("beacon", "light.rs", "a slice past the end", [
        ("let (committee, rest) = rest.split_at_checked(length)?;", "let (committee, rest) = rest.split_at(length);")]),
    ("beacon", "light.rs", "a division by zero", [
        ("        .checked_div(s.epochs_per_sync_committee_period)\n        .unwrap_or(0)", "        / s.epochs_per_sync_committee_period")]),
    ("beacon", "light.rs", "an overflow", [
        ("start..start.saturating_add(count.min(MOST_LIGHT_UPDATES))", "start..start + count.min(MOST_LIGHT_UPDATES)")]),
    ("json", "read.rs", "a recursion without a visible end", [
        ("            Some(inner) => inner,\n", "            Some(_) => levels,\n")]),
    ("json", "read.rs", "an index past the end", [
        ("        match self.text.get(self.at) {\n            Some(byte) => *byte,\n            None => 0,\n        }", "        self.text[self.at]")]),
    ("json", "read.rs", "an underflow", [
        ("let both = (code & 0x3ff) << 10 | (low & 0x3ff);", "let both = (code - 0xd801) << 10 | (low & 0x3ff);")]),
    ("json", "write.rs", "a recursion without an end", [("                put(out, item);", "                put(out, value);")]),
    ("json", "hex.rs", "an index past the end", [("DIGITS[(byte >> 4) as usize]", "DIGITS[(byte >> 3) as usize]")]),
    ("yaml", "read.rs", "a recursion without a visible end", [
        ("return self.list(column, inner);", "return self.list(column, levels);")]),
    ("yaml", "read.rs", "an underflow", [("                _ => start -= 1,", "                _ => start -= 2,")]),
    ("yaml", "read.rs", "a loop without an end", [
        ("            Some(byte) if is_space(*byte) => end -= 1,", "            Some(byte) if is_space(*byte) => {}")]),
    ("config", "file.rs", "an overflow", [("carry.saturating_add(*byte as u32 * 10)", "carry + *byte as u32 * 10")]),
    ("config", "file.rs", "an index that nothing bounds", [
        ("if let Some(planned) = spec.epochs.get_mut(fork.index()) {\n                *planned = epoch;\n            }",
         "spec.epochs[fork.index()] = epoch;")]),
    ("slashing_protection", "file.rs", "an overflow", [("number.checked_mul(10)", "Some(number * 10)")]),
    ("slashing_protection", "file.rs", "an overflow", [
        ("number.checked_add((digit - b'0') as u64)", "Some(number + (digit - b'0') as u64)")]),
    ("http", "response.rs", "a slice past the end", [
        ("    match bytes.split_at_checked(count) {\n        Some(parts) => parts,\n        None => (bytes, &[]),\n    }",
         "    bytes.split_at(count)")]),
    ("http", "response.rs", "an overflow", [
        ("self.head = self.head.saturating_add(part.len());", "self.head += part.len();")]),
    ("http", "response.rs", "an underflow", [
        ("self.most_body.saturating_sub(self.body.len())", "self.most_body - self.body.len()")]),
    ("follow", "planner.rs", "an overflow", [
        ("Ask::BlockAt(slot) => self.next_slot = slot.saturating_add(1),", "Ask::BlockAt(slot) => self.next_slot = slot + 1,")]),
    ("follow", "planner.rs", "an index into an empty list", [
        ("if let Some(block) = self.waiting.last() {\n            return", "if let block = &self.waiting[0] {\n            return")]),
    ("fork_choice", "attestations.rs", "a loop without an end", [
        ("                i += 1;\n                k += 1;\n", "")]),
    ("engine", "payloads.rs", "an index past the end", [
        ("digits.len() > 64 || ", ""),
        ("*payload.base_fee_per_gas.get_mut(place)? = *byte;", "payload.base_fee_per_gas[place] = *byte;")]),
    ("engine", "token.rs", "a subtraction below zero", [
        ("match bytes.len().saturating_sub(at) {", "match at - bytes.len() {")]),
    ("beacon", "connection.rs", "a slice past the end", [
        ("buffer.get(..count).unwrap_or(&[])", "&buffer[..count + 1]")]),
    ("slasher", "files.rs", "a loop without an end", [
        ("    for _ in 0..content.len() {\n        let Some((one, after)) = vote(rest)", "    loop {\n        let Some((one, after)) = vote(rest)"),
        ("        rest = after;\n    }\n    votes", "    }\n    votes")]),
    ("slasher", "slasher.rs", "a loop without an end", [
        ("    for _ in 0..usize::BITS {\n        if low >= high {", "    loop {\n        if low >= high {"),
        ("            low = middle.saturating_add(1);", "            low = middle;")]),
    ("slasher", "cells.rs", "a division by zero", [
        ("let row = validator.checked_div(self.validators).unwrap_or(0);\n        let turn",
         "let row = validator / self.validators;\n        let turn")]),
    ("slasher", "cells.rs", "an overflow", [
        ("let at = across.saturating_mul(self.epochs).saturating_add(down);", "let at = across * self.epochs + down;")]),
    ("slasher", "cells.rs", "an index past the end", [
        ("        match self.cells.get(at) {\n            Some(cell) => *cell,\n            None => 0,\n        }",
         "        self.cells[at]")]),
    ("slasher", "config.rs", "an overflow", [
        ("let cells = self.epochs.saturating_mul(self.validators);", "let cells = self.epochs * self.validators;")]),
    ("beacon", "slashing.rs", "an underflow", [
        ("let rounds = now.saturating_sub(first).checked_div(period)", "let rounds = (now - first).checked_div(period)")]),
    ("beacon", "slashing.rs", "a division by zero", [
        (".checked_div(self.slot_ms)\n            .unwrap_or(0);", "/ self.slot_ms;")]),
    ("beacon", "never_panics.rt", "a clock that may panic", [
        ("UNIX_EPOCH.try_elapsed()", "UNIX_EPOCH.elapsed()")]),
    ("beacon", "never_panics.rt", "a pause that may panic", [
        ("let _ = std::thread::try_sleep(", "std::thread::sleep(")]),
    ("beacon", "news.rs", "an index past the end", [
        ("            let Some(event) = self.columns.next() else {\n                break;\n            };\n            out.push(event);",
         "            out.push(self.columns.front.remove(0));")]),
    ("transition", "trust.rs", "a division by zero", [
        ("divide(balance, churn.saturating_mul(200))", "balance / churn.saturating_mul(200)")]),
    ("engine", "version.rs", "an index into an empty list", [
        ("    let Some(client) = list.items().first() else {\n        return Err(EngineError::Answer(\"there is no client\"));\n    };",
         "    let client = &list.items()[0];")]),
    ("beacon", "validating.rs", "an index past the end", [
        ("        let entry = store.entries.get(store.find(root)?)?;\n        Some(entry.state().latest_block_header",
         "        let entry = &store.entries[store.find(root)?];\n        Some(entry.state().latest_block_header")]),
    ("beacon", "chain.rs", "a missing column", [
        ("        for ((message, sidecar), is_proved) in messages.into_iter().zip(&sidecars).zip(proved) {",
         "        for (i, (message, is_proved)) in messages.into_iter().zip(proved).enumerate() {\n            let sidecar = &sidecars[i];")]),
    ("beacon", "node.rs", "an index past the end", [
        ("        let Some(entry) = self.store.entries.get(place) else {\n            return Ok(());\n        };\n        let s",
         "        let entry = &self.store.entries[place];\n        let s")]),
    ("beacon", "node.rs", "an overflow", [
        (".saturating_add(self.store.genesis_time_ms)\n                .saturating_add(cutoff)",
         ".saturating_add(self.store.genesis_time_ms + cutoff)")]),
    ("beacon", "node.rs", "a division by zero", [
        ("self.anchor.slot.checked_div(per_epoch).unwrap_or(0)", "self.anchor.slot / per_epoch")]),
    ("beacon", "source.rs", "a slice past the end", [
        ("answer.get(..answer.len().min(200)).unwrap_or(answer)", "&answer[..200]")]),
    ("beacon", "files.rs", "a division by zero", [
        ("slot.checked_div(spec.slots_per_epoch).unwrap_or(0)", "slot / spec.slots_per_epoch")]),
    ("beacon", "commands.rs", "a slice past the end, on two threads", [
        ("    let (Some(left), Some(right)) = (pubkeys.get(..half), pubkeys.get(half..)) else {\n        return vec![KeyBatch::of(pubkeys)];\n    };",
         "    let (left, right) = (&pubkeys[..half + 1], &pubkeys[half..]);")]),
    ("beacon", "commands.rs", "a thread that may panic", [
        ("        || decompress(left, threads / 2),", "        || decompress(&left[1..], threads / 2),")]),
    ("beacon", "commands.rs", "a subtraction below zero", [
        ("        || decompress(right, threads - threads / 2),", "        || decompress(right, threads / 2 - threads),")]),
    ("beacon", "commands.rs", "a panic if nobody reads the output", [
        ("        print(&describe(&s, &mut state))?;", "        println!(\"{}\", describe(&s, &mut state));")]),
    ("beacon", "commands.rs", "an index into an empty list", [
        ("    let [first, paths @ ..] = options.paths.as_slice() else {\n        return Err(\"no state is given\".to_string());\n    };",
         "    let (first, paths) = (&options.paths[0], &options.paths[1..]);")]),
    ("beacon", "keys.rs", "a slice past the end, on two threads", [
        ("(saved.get(..half), saved.get(half..))", "(Some(&saved[..half + 1]), saved.get(half..))")]),
    ("beacon", "keys.rs", "an overflow", [("found = found.saturating_add(batch.len());", "found += batch.len();")]),
    ("bls", "signatures.rs", "a copy of another length", [
        ("let (x, y) = out.split_at_mut(48);", "let (x, y) = out.split_at_mut(47);")]),
    ("store", "columns.rs", "an overflow", [
        ("let end = first.saturating_add(part.size);", "let end = first + part.size;")]),
    ("store", "columns.rs", "a slice past the end", [
        ("self.content.get(first as usize..end as usize)", "Some(&self.content[first as usize..end as usize])")]),
    ("store", "era.rs", "a slice past the end", [
        ("rest.split_at_checked(length)?", "rest.split_at(length)")]),
    ("store", "era.rs", "a loop without an end", [
        ("        rest = after;\n        if (place == 0)", "        if (place == 0)")]),
    ("store", "recovery.rs", "a loop without an end", [("            self.candidates.pop();\n", "")]),
    ("store", "columns.rs", "a shift by too much", [
        ("1u128.wrapping_shl(column as u32)", "1u128 << (column as u32 + 1)")]),
    ("store", "columns.rs", "a slice past the end", [
        ("content.get(..size).unwrap_or(content)", "&content[..size]")]),
    ("store", "columns.rs", "an underflow", [
        ("part.offset.saturating_sub(HEAD as u64)", "(part.offset - HEAD as u64)")]),
    ("store", "names.rs", "an overflow", [
        ("number.checked_mul(10)?.checked_add(digit as u64)?", "number * 10 + digit as u64")]),
    ("store", "names.rs", "an index past the end", [("*text.get(place)?", "text[place]")]),
    ("snappy", "frames.rs", "an underflow", [
        ("if size < CHECKSUM || size - CHECKSUM > most {", "if size - CHECKSUM > most {")]),
    ("snappy", "frames.rs", "a loop without an end", [
        ("            put_chunk(&mut out, UNCOMPRESSED, checksum, data);\n        }\n        rest = after;\n",
         "            put_chunk(&mut out, UNCOMPRESSED, checksum, data);\n        }\n")]),
    ("reqresp", "payload.rs", "a shift by too much", [
        ("if self.bits > 63 || self.bits == 63 && byte > 1 {", "if self.bits == 63 && byte > 1 {")]),
    ("reqresp", "payload.rs", "a loop without an end", [("        rest >>= 7;\n", "")]),
    ("reqresp", "limiter.rs", "a division by zero", [
        ("share: share.max(1),", "share,"),
        ("let count = count.saturating_mul(self.share).max(1);", "let count = count.saturating_mul(self.share);")]),
    ("keystore", "aes.rs", "an index past the end", [
        ("    for round in 1..ROUNDS + 1 {\n        let mut next", "    for round in 1..ROUNDS + 2 {\n        let mut next")]),
    ("keystore", "hmac.rs", "an overflow", [
        ("while i < 255 && out.len() < length {", "while i <= 255 && out.len() < length {")]),
    ("keystore", "scrypt.rs", "a loop without an end", [("        rest = after;\n", "")]),
    ("keystore", "password.rs", "a loop without an end", [
        ("_ => left = half,", "_ => left = left.saturating_sub(half),")]),
    ("keystore", "path.rs", "an underflow", [
        ("    if !digit.is_ascii_digit() {\n        return None;\n    }\n", "")]),
    ("beacon_api", "connection.rs", "an overflow", [
        ("self.sent = self.sent.saturating_add(count);", "self.sent += count;")]),
    ("beacon_api", "connection.rs", "a slice past the end", [
        ("Some(sent) => self.body.get(sent..).unwrap_or(&[]),", "Some(sent) => &self.body[sent..],")]),
    ("beacon_api", "connection.rs", "an underflow", [
        ("self.searched = self.input.len().saturating_sub(3);", "self.searched = self.input.len() - 3;")]),
    ("beacon_api", "answers.rs", "a division by zero", [
        ("slot.checked_div(s.slots_per_epoch).unwrap_or(0)", "slot / s.slots_per_epoch")]),
    ("beacon_api", "request.rs", "a slice past the end", [
        ("bytes.get(..end).map(std::str::from_utf8)", "Some(std::str::from_utf8(&bytes[..end]))")]),
    ("gossip", "topics.rs", "an overflow", [
        ("                    .saturating_mul(10)\n                    .saturating_add((*digit - b'0') as u64)",
         "                    * 10\n                    + (*digit - b'0') as u64")]),
    ("peers", "pool.rs", "an underflow", [
        ("if count == 0 || !is_old && waiting >= BUFFER {", "if !is_old && waiting >= BUFFER {")]),
    ("peers", "shelf.rs", "an overflow", [
        ("parcel.slot.saturating_add(1) >= newest", "parcel.slot + 1 >= newest")]),
    ("peers", "shelf.rs", "an overflow", [
        ("self.rest_until = now.saturating_add(pause);", "self.rest_until = now + pause;")]),
    ("peers", "pace.rs", "an overflow", [
        ("time.saturating_mul(self.open.saturating_add(1))", "time * (self.open + 1)")]),
    ("peers", "pool.rs", "an overflow", [
        ("time.saturating_mul(SLOW).saturating_add(LEEWAY) < took", "time * SLOW + LEEWAY < took")]),
    ("peers", "pool.rs", "a loop without an end", [
        ("        for _ in 0..BUFFER {\n", "        loop {\n")]),
    ("peers", "backfill.rs", "an overflow", [
        ("self.number = self.number.saturating_add(1);", "self.number += 1;")]),
    ("peers", "backfill.rs", "an underflow", [
        ("first.saturating_add(count.saturating_sub(1))", "first + count - 1")]),
    ("peers", "backfill.rs", "a loop without an end", [
        ("        for _ in 0..MOST_BATCHES {\n", "        loop {\n")]),
    ("beacon", "backfill.rs", "a division by zero", [
        ("since.checked_rem(store.s.slot_duration_ms).unwrap_or(0)", "since % store.s.slot_duration_ms")]),
    ("beacon", "backfill.rs", "an underflow", [
        ("    epoch\n        .saturating_sub(epochs)\n        .saturating_mul(s.slots_per_epoch)",
         "    (epoch - epochs) * s.slots_per_epoch")]),
    ("peers", "backfill.rs", "an index past the end", [
        ("let is_here = linked.data.iter().any(|(index, _)| index == column);",
         "let is_here = linked.data[0].0 == *column;")]),
    ("beacon", "backfill.rs", "a split past the end", [
        ("fill.ready.split_off(taken.min(fill.ready.len()))", "fill.ready.split_off(taken.saturating_add(1))")]),
    ("beacon", "backfill.rs", "an overflow", [
        ("fill.saved_at.saturating_add(FILL_PAUSE)", "fill.saved_at + FILL_PAUSE")]),
    ("store", "index.rs", "a division by zero", [
        ("let Some(own) = state.slot.checked_div(window) else {",
         "let Some(own) = Some(state.slot / window) else {")]),
    ("beacon", "state_diff.rs", "a slice past the end", [
        ("new.extend_from_slice(old.get(place..place.checked_add(count)?)?);",
         "new.extend_from_slice(&old[place..place.checked_add(count)?]);")]),
    ("beacon", "state_diff.rs", "an overflow", [("old.wrapping_add(change)", "old + change")]),
    ("beacon", "archive.rs", "a division by zero", [
        ("let window = place.slot.checked_div(self.layers.diffs).unwrap_or(0);",
         "let window = place.slot / self.layers.diffs;")]),
    ("beacon", "archive.rs", "an index past the end", [
        ("if let Some(name) = blocks.get(*place)", "if let Some(name) = Some(&blocks[*place])")]),
    ("beacon", "older.rs", "an overflow", [
        ("self.rest_until = now.saturating_add(REST_MS);", "self.rest_until = now + REST_MS;")]),
    ("beacon", "older.rs", "an overflow", [
        ("count = count.saturating_add(1);", "count += 1;")]),
    ("beacon", "server.rs", "an overflow", [
        ("            if client.talk.is_waiting() {\n                waiting = waiting.saturating_add(1);\n",
         "            if client.talk.is_waiting() {\n                waiting += 1;\n")]),
    ("peers", "search.rs", "an overflow", [("self.pause.saturating_mul(2)", "(self.pause * 2)")]),
    ("peers", "book.rs", "an overflow", [
        ("entry.failures = entry.failures.saturating_add(1);", "entry.failures += 1;")]),
    ("link", "link.rs", "a slice past the end", [
        ("            input.get(used..).unwrap_or(&[]).to_vec()\n", "            input[used..].to_vec()\n")]),
    ("link", "link.rs", "an overflow", [
        ("self.held_bytes = self.held_bytes.saturating_add(rpc.len());", "self.held_bytes += rpc.len();")]),
    ("beacon", "network/udp.rs", "a slice past the end", [
        ("buffer.get(..size).unwrap_or(&[]).to_vec()", "buffer[..size].to_vec()")]),
    ("beacon", "network/mod.rs", "an overflow", [
        ("handshakes = handshakes.saturating_add(1);", "handshakes += 1;")]),
    ("beacon", "network/mod.rs", "an overflow", [
        ("                count = count.saturating_add(1);\n            }\n        }\n        count",
         "                count += 1;\n            }\n        }\n        count")]),
    ("beacon", "network/mod.rs", "an overflow", [
        (".push((name, now.saturating_add(QUIC_REST)));", ".push((name, now + QUIC_REST));")]),
    ("beacon", "join.rs", "limits the wrong way around", [
        ("""        .max(spec.custody_requirement)
        .min(spec.number_of_custody_groups);""",
         "        .clamp(spec.custody_requirement, spec.number_of_custody_groups);")]),
    ("beacon", "pipe.rs", "an underflow in what waits to be written", [
        ("sending.waiting = sending.waiting.saturating_sub(bytes.len());", "sending.waiting -= bytes.len();")]),
    ("beacon", "api.rs", "an index past the end", [
        ("let entry = store.entries.get(place)?;", "let entry = &store.entries[place];")]),
    ("beacon", "api.rs", "an overflow", [
        ("        checkpoint.epoch.saturating_mul(per_epoch)\n", "        checkpoint.epoch * per_epoch\n")]),
    ("beacon", "api.rs", "a division by zero", [
        ("entry.slot.checked_div(per_epoch).unwrap_or(0)", "entry.slot / per_epoch")]),
    ("engine", "blobs.rs", "an overflow", [
        ("s.field_elements_per_blob.checked_mul(32)", "Some(s.field_elements_per_blob * 32)")]),
    ("beacon", "proving.rs", "a slice past the end, on two threads", [
        ("(blobs.get(..half), blobs.get(half..))\n    {\n", "(Some(&blobs[..half + 2]), blobs.get(half..))\n    {\n")]),
    ("beacon", "proving.rs", "a division by zero", [
        ("proofs.len().checked_div(blobs.len()).unwrap_or(0)", "(proofs.len() / blobs.len())")]),
    ("beacon", "proving.rs", "a slice past the end of the proofs", [
        ("(proofs.get(..cut), proofs.get(cut..))", "(Some(&proofs[..cut + 1]), proofs.get(cut..))")]),
    ("beacon", "proving.rs", "an underflow", [
        ("(setup, right, commitments, threads - threads / 2)", "(setup, right, commitments, threads / 2 - threads)")]),
    ("beacon", "fetcher.rs", "an overflow", [("now.saturating_add(ASK_AGAIN)", "now + ASK_AGAIN")]),
    ("beacon", "chain.rs", "a rotation past the end", [("made.rotate_left(start);", "made.rotate_left(now as usize);")]),
    ("beacon", "chain.rs", "a division by zero", [
        ("(now as usize).checked_rem(made.len()).unwrap_or(0)", "now as usize % made.len()")]),
    ("beacon", "chain.rs", "a removal one past the place that was found", [
        ("self.made.swap_remove(place);", "self.made.swap_remove(place + 1);")]),
    ("beacon", "network/discover.rs", "an underflow", [
        ("&& now.saturating_sub(self.last_lookup) >= APART", "&& now - self.last_lookup >= APART")]),
    ("beacon", "chain.rs", "a removal past the end", [
        ("\n                    && place < front.peers.len()\n", "\n")]),
    ("beacon", "server.rs", "a slice past the end", [
        ("output.get(*sent..).unwrap_or(&[])", "&output[*sent..]")]),
    ("beacon", "server.rs", "an underflow", [
        ("now.saturating_sub(self.written)", "now - self.written")]),
    ("bls", "signing.rs", "an underflow", [("for i in 0..16u32 {", "for i in 0..17u32 {")]),
    ("validator_core", "clock.rs", "an overflow", [
        ("self.slot_length.saturating_mul(parts) / PARTS", "self.slot_length * parts / PARTS")]),
    ("validator_core", "frames.rs", "a slice of another length", [
        ("out.copy_from_slice(&hash[..8]);", "out.copy_from_slice(&hash[..9]);")]),
    ("validator_core", "checks.rs", "an overflow", [
        ("bytes.get(start..start.checked_add(OFFSET)?)?", "bytes.get(start..start + OFFSET)?")]),
    ("validator", "commands.rs", "a slice past the end", [
        ("    match graffiti.get_mut(..text.len()) {\n        Some(start) => start.copy_from_slice(text.as_bytes()),\n        None => return Err(\"--graffiti has more than 32 bytes\".to_string()),\n    }\n",
         "    graffiti[..text.len()].copy_from_slice(text.as_bytes());\n")]),
    ("validator", "keeper.rs", "an overflow", [
        ("self.length.saturating_add(bytes.len() as u64)", "self.length + bytes.len() as u64")]),
    ("validator", "keys.rs", "a slice past the end", [
        ("(asked.get(..half), asked.get(half..))", "(Some(&asked[..half + 1]), asked.get(half..))")]),
    ("validator", "keys.rs", "an overflow", [("self.next = self.next.saturating_add(1);", "self.next += 1;")]),
    ("validator", "keymanager.rs", "an underflow", [
        ("bytes.len().saturating_sub(request.body.len())", "bytes.len() - request.body.len()")]),
    ("validator_core", "keymanager.rs", "an index past the end", [
        ("let theirs = given.get(i).copied().unwrap_or(0);", "let theirs = given[i];")]),
    ("validator_core", "per_key.rs", "a slice past the end", [
        ("    graffiti\n        .get_mut(..text.len())?\n        .copy_from_slice(text.as_bytes());",
         "    graffiti[..text.len()].copy_from_slice(text.as_bytes());")]),
    ("validator_core", "remote.rs", "an underflow", [
        ("match fork.index().checked_sub(1) {", "match Some(fork.index() - 1) {")]),
    ("pools", "votes.rs", "an index past the end", [
        ("            if place >= kept.len() {\n                return false;\n            }\n", "")]),
    ("pools", "votes.rs", "an overflow", [("i = i.saturating_add(1);", "i += 1 << 62;")]),
    ("pools", "contents.rs", "an underflow", [
        ("if s.has(Fork::Altair) && !s.has(Fork::Izar) && slot > 0 {",
         "if s.has(Fork::Altair) && !s.has(Fork::Izar) {")]),
    ("pools", "attestations.rs", "an overflow", [
        ("tries.saturating_mul(most as usize)", "tries * most as usize")]),
    ("pools", "attestations.rs", "an index past the end", [
        ("let Some(candidate) = candidates.get_mut(place) else {\n                break;\n            };",
         "let candidate = &mut candidates[place];")]),
    ("produce", "blobs.rs", "an index past the end", [
        ("Seq::new(of_blob.get(index)?.clone())", "Seq::new(of_blob[index].clone())")]),
    ("produce", "blobs.rs", "an overflow", [("cells.len().checked_mul(columns)", "Some(cells.len() * columns)")]),
    ("produce", "errand.rs", "an overflow", [("start.saturating_add(duration / 6)", "start + duration / 6")]),
    ("produce", "errand.rs", "a loop without an end", [
        ("for _ in 0..doublings {\n            pause = pause.saturating_mul(2);\n        }",
         "while pause < 25 << doublings {\n            pause = pause.saturating_mul(1);\n        }")]),
    ("engine", "built.rs", "an overflow", [("count.checked_mul(per_blob)", "Some(count * per_blob)")]),
    ("beacon_api", "request.rs", "an overflow", [
        ("let used = start.saturating_add(length);", "let used = start + length;")]),
    ("beacon_api", "contents.rs", "a slice past the end", [
        ("        12 => bytes.get(12..)?,", "        12 => &bytes[12..],")]),
    ("beacon_api", "reading.rs", "an overflow", [
        ("let part = *byte as u32 * 10 + (carry & 255);", "let part = *byte as u32 * 10 + carry;")]),
    ("beacon_api", "registry.rs", "a loop without an end", [
        ("    for _ in 0..=64 {", "    while !rest.is_empty() {"),
        ("rest = if key < middle { low } else { high };", "rest = if key < middle { rest } else { high };")]),
    ("beacon_api", "registry.rs", "a division by zero", [
        ("state.slot.checked_div(s.slots_per_epoch).unwrap_or(0)", "state.slot / s.slots_per_epoch")]),
    ("beacon", "desk.rs", "a division by zero", [
        ("position.checked_div(size).unwrap_or(0) as usize", "(position / size) as usize")]),
    ("beacon", "desk.rs", "a shift by too much", [
        ("1u64.wrapping_shl(*subnet as u32)", "1u64 << (*subnet + 1)")]),
    ("beacon", "desk.rs", "an overflow", [
        ("slot.saturating_mul(node.settings.spec.slot_duration_ms)", "(slot * node.settings.spec.slot_duration_ms)")]),
    ("beacon", "validating.rs", "an overflow", [
        ("remainder(before.saturating_add(committee), subnets)", "remainder(before + committee, subnets)")]),
    ("beacon", "validating.rs", "an index past the end", [
        ("flags.get(*index as usize).is_some_and(|flags| *flags != 0)", "*flags.get(*index as usize).unwrap() != 0")]),
    ("beacon", "network/subnets.rs", "a shift by too much", [
        ("Topic::Vote(subnet) if subnet < 64 =>", "Topic::Vote(subnet) if subnet <= 64 =>")]),
    ("beacon", "network/subnets.rs", "an index past the end", [
        ("name.get((place / 8) as usize).copied().unwrap_or(0)", "name[place as usize]")]),
    ("beacon", "network/place.rs", "an overflow", [
        ("self.sequence.saturating_add(1)", "self.sequence + 1")]),
    ("beacon", "execution.rs", "an overflow", [
        ("milliseconds().saturating_add(wait)", "milliseconds() + wait")]),
    ("beacon", "chain.rs", "an overflow", [
        ("now <= slot.saturating_add(1)\n", "now <= slot + 1\n")]),
    ("beacon", "serve.rs", "an overflow", [
        ("let mut first = slot.saturating_add(1);", "let mut first = slot + 1;")]),
    ("beacon", "chain.rs", "an overflow", [
        ("milliseconds().saturating_add(RETRY_TIME)", "milliseconds() + RETRY_TIME")]),
    ("fork_choice", "tree.rs", "an index past the end", [
        ("balances.each.get(validator).copied().unwrap_or(0)", "balances.each[validator]")]),
    ("fork_choice", "tree.rs", "an underflow", [
        ("*score = score.saturating_sub(balance);", "*score -= balance;")]),
    ("validator", "payload_committee.rs", "an underflow", [
        ("now().saturating_sub(board.clock.start_of(slot))", "now() - board.clock.start_of(slot)")]),
    ("beacon_api", "duties.rs", "a division by zero", [
        ("slot.checked_div(s.slots_per_epoch).unwrap_or(0)", "slot / s.slots_per_epoch")]),
    ("beacon", "rewards.rs", "an index past the end", [
        ("part.penalties.get(index).copied().unwrap_or(0)", "part.penalties[index]")]),
    ("beacon", "commands.rs", "an index past the end", [
        ("paths.get(index.saturating_add(1))", "Some(&paths[index.saturating_add(1)])")]),
    ("fork_choice", "tree.rs", "an index past the end", [
        ("        while validator < balances.len() {\n            let balance = balances[validator];",
         "        while validator <= balances.len() {\n            let balance = balances[validator];")]),
    ("fork_choice", "proposer.rs", "an overflow", [
        ("before.slot.checked_add(1) == Some(entry.slot)", "before.slot + 1 == entry.slot")]),
    ("fork_choice", "proposer.rs", "an index past the end", [
        ("        let Some(entry) = self.entries.get(place) else {\n            return false;\n        };",
         "        let entry = &self.entries[place];")]),
    ("fork_choice", "tree.rs", "an overflow", [
        ("rest.saturating_add(empty).saturating_add(full)", "rest + empty + full")]),
    ("beacon_api", "state_parts.rs", "a division by zero", [
        ("slot.checked_div(s.slots_per_epoch).unwrap_or(0)", "slot / s.slots_per_epoch")]),
    ("beacon_api", "state_parts.rs", "a division by zero", [
        ("epoch.checked_rem(length).unwrap_or(0)", "epoch % length")]),
    ("pools", "payloads.rs", "an overflow", [
        ("key.0.saturating_add(SLOTS_KEPT)", "key.0 + SLOTS_KEPT")]),
    ("transition", "income.rs", "an underflow", [
        ("self.balance(proposer)?.saturating_sub(before)", "self.balance(proposer)? - before")]),
    ("validator_core", "checks.rs", "a slice past the end", [
        ("bytes.get(block..after).ok_or(CUT)?", "&bytes[block..after]")]),
    ("beacon", "rewards.rs", "an overflow", [
        ("epoch\n            .checked_add(2)", "Some(epoch + 2)")]),
    ("beacon", "network/subnets.rs", "a shift by too much", [
        ("Topic::Column(subnet) if subnet < 128 =>", "Topic::Column(subnet) =>")]),
    ("beacon", "chain.rs", "a division by zero", [
        ("(columns.len() as u64).checked_div(per_group.unwrap_or(1).max(1))", "Some(columns.len() as u64 / per_group.unwrap_or(1))")]),
    ("beacon", "network/mod.rs", "an index past the end", [
        ("    words.truncate(8);\n", "    words.truncate(8);\n    let _ = &words[7];\n")]),
    ("builder", "wei.rs", "a division by zero", [
        ("        if by == 0 {\n            return Wei { parts };\n        }\n", "")]),
    ("builder", "wei.rs", "an index past the end", [
        ("let byte = bytes.get(place).copied().unwrap_or(0);", "let byte = bytes[place.saturating_add(1)];")]),
    ("builder", "bids.rs", "an underflow", [
        ("let step = (parent / 1024).saturating_sub(1);", "let step = parent / 1024 - 1;")]),
    ("beacon", "builders.rs", "an index past the end", [
        ("&& place < self.kept.len()", "&& place <= self.kept.len()")]),
    ("beacon", "desk.rs", "an overflow", [
        ("block_number: parent.block_number.saturating_add(1),", "block_number: parent.block_number + 1,")]),
    ("validator", "planning.rs", "an overflow", [
        ("for epoch in [epoch, epoch.saturating_add(1)] {\n            // Who", "for epoch in [epoch, epoch + 1] {\n            // Who")]),
    ("validator_core", "exits.rs", "an overflow", [
        (".saturating_add(s.shard_committee_period);", " + s.shard_committee_period;")]),
    ("validator_core", "exits.rs", "an underflow", [
        ("let before = match fork.index().checked_sub(1) {", "let before = match Some(fork.index() - 1) {")]),
    ("validator_core", "exits.rs", "an underflow", [
        ("start_ms.saturating_sub(now_ms) / 1000", "(start_ms - now_ms) / 1000")]),
    ("validator", "exits.rs", "an overflow", [
        ("if head_epoch.saturating_add(1) < current {", "if head_epoch + 1 < current {")]),
    ("validator", "exits.rs", "a division by zero", [
        ("since.checked_div(epoch_ms).unwrap_or(0)", "since / epoch_ms")]),
    ("validator", "exits.rs", "an overflow", [
        ("let end = now().saturating_add(ASK_MS);", "let end = now() + ASK_MS;")]),
    # HTTPS
    ("http", "request.rs", "a slice past the end", [
        ("Some(at) => host.get(..at).unwrap_or(host),", "Some(at) => &host[..at + 2],")]),
    ("beacon", "secure.rs", "a slice past the end", [
        ("self.session.receive(buffer.get(..count).unwrap_or(&[]))", "self.session.receive(&buffer[..count + 1])")]),
    ("validator", "secure.rs", "a slice past the end", [
        ("let count = buffer.len().min(secure.plain.len());", "let count = secure.plain.len();"),
        ("if let Some(place) = buffer.get_mut(..count) {\n                    place.copy_from_slice(&taken);\n                }",
         "buffer[..count].copy_from_slice(&taken);")]),
    ("beacon", "server.rs", "a slice past the end", [
        (".write(waiting.get(..count).unwrap_or(&[]))", ".write(&waiting[..MOST_SEALED])")]),
    ("beacon", "server.rs", "an overflow", [
        ("secure.sent = secure.sent.saturating_add(count);", "secure.sent += count;")]),
    ("validator", "secure.rs", "a subtraction below zero", [
        ("let left = end.saturating_sub(now());", "let left = end - now();")]),
    # distributed validators
    ("beacon_api", "chunks.rs", "an overflow", [("total = total.saturating_add(length);", "total += length;")]),
    ("beacon_api", "chunks.rs", "a slice past the end", [
        ("body.extend_from_slice(bytes.get(start..end).unwrap_or(&[]));", "body.extend_from_slice(&bytes[start..end]);")]),
    ("validator_core", "selections.rs", "an index past the end", [
        ("for (wanted, answer) in asked.iter().zip(answers) {", "for (place, wanted) in asked.iter().enumerate() {\n            let answer = &answers[place];")]),
    ("validator", "distributed.rs", "an overflow", [
        ("let after = clock.first_slot(epoch.saturating_add(2));", "let after = clock.first_slot(epoch + 2);")]),
    ("validator", "distributed.rs", "an underflow", [
        ("let late = now().saturating_sub(board.clock.start_of(slot));", "let late = now() - board.clock.start_of(slot);")]),
    # the thread that writes older blocks
    ("beacon", "writer.rs", "an index past the end", [
        ("let any = !jobs.is_empty();", "let any = !jobs[0].records.is_empty() || !jobs.is_empty();")]),
    ("beacon", "backfill.rs", "an overflow", [
        ("self.fill_after = now.saturating_add(FILL_REST);", "self.fill_after = now + FILL_REST;")]),
    # builders that the validators name
    ("builder", "direct.rs", "an index past the end", [("*bytes.get_mut(count)? = value;", "bytes[count] = value;")]),
    ("builder", "direct.rs", "an overflow", [
        ("value.saturating_add(execution_payment.min(max_execution_payment))", "value + execution_payment.min(max_execution_payment)")]),
    ("beacon", "direct.rs", "an underflow", [
        ("let wait_ms = deadline_ms.saturating_sub(milliseconds());", "let wait_ms = deadline_ms - milliseconds();")]),
    ("beacon", "direct.rs", "an overflow", [
        ("errand.deadline_ms.min(now.saturating_add(errand.wait_ms))", "errand.deadline_ms.min(now + errand.wait_ms)")]),
    ("beacon", "direct.rs", "an overflow", [
        ("let deadline = milliseconds().saturating_add(SUBMIT_MS);", "let deadline = milliseconds() + SUBMIT_MS;")]),
    ("beacon", "desk.rs", "an overflow", [
        ("start_of(node, slot).saturating_add(node.settings.spec.slot_duration_ms / 6)",
         "start_of(node, slot) + node.settings.spec.slot_duration_ms / 6")]),
    ("beacon", "desk.rs", "an overflow", [("let deadline = now.saturating_add(BID_MS);", "let deadline = now + BID_MS;")]),
    ("beacon_api", "posts.rs", "a slice past the end", [
        ("let bytes = request.body.get(start..start.checked_add(8)?)?;", "let bytes = &request.body[start..start + 8];")]),
    # port mapping, IPv6, the receive buffer and pruning
    ("portmap", "address.rs", "a slice past the end", [("let scheme = url.get(..7)?;", "let scheme = &url[..7];")]),
    ("portmap", "xml.rs", "a slice past the end", [("let local = name.get(start..)?;", "let local = &name[start + 1..];")]),
    ("portmap", "pmp.rs", "a slice past the end", [
        ("match bytes.get(at..).and_then(|rest| rest.first_chunk::<4>()) {", "match bytes[at..].first_chunk::<4>() {")]),
    ("portmap", "route.rs", "an index past the end", [
        ("let [destination, gateway, flags, _, _, metric, mask] = fields.as_slice() else {\n            continue;\n        };",
         "let (destination, gateway, flags, metric, mask) =\n            (&fields[0], &fields[1], &fields[2], &fields[5], &fields[6]);")]),
    ("portmap", "lease.rs", "an overflow", [("now.saturating_add(seconds.saturating_mul(1000))", "now + seconds * 1000")]),
    ("beacon", "network/mapping.rs", "an overflow", [("        wait = wait.saturating_mul(2);\n", "        wait *= 2;\n")]),
    ("beacon", "network/mapping.rs", "a slice past the end", [
        ("let Some(location) = ssdp::location(buffer.get(..count).unwrap_or(&[])) else {",
         "let Some(location) = ssdp::location(&buffer[..count + 1]) else {")]),
    ("beacon", "network/listen.rs", "an underflow", [
        ("    if size >= BUFFER {\n        return None;\n    }", "    if size == BUFFER {\n        return None;\n    }"),
        ("        size / 1024\n", "        (BUFFER - size) / 1024\n")]),
    ("beacon", "never_panics.rt", "a slice past the end", [
        ("let size = value.first_chunk::<4>()?;", "let size = value[usize::from(length[0])..].first_chunk::<4>()?;")]),
    ("beacon", "network/prune.rs", "an index past the end", [
        ("let is_out = is_gone.get(place).copied().unwrap_or(true)", "let is_out = is_gone[place + 1]")]),
    ("beacon", "network/prune.rs", "an overflow", [("                    shared = shared.saturating_add(1);", "                    shared += 1;")]),
    ("xmss", "hash.rs", "a slice past the end", [
        ("    if message.len() < START {\n        return;\n    }\n", "")]),
    ("xmss", "hash.rs", "a loop without an end", [("        at += 1;\n", "")]),
    ("xmss", "verify.rs", "an index past the end", [
        ("    while i < CHAINS {\n        // Two bits", "    while i <= CHAINS {\n        // Two bits")]),
    ("xmss", "verify.rs", "a loop without an end", [("        i += 1;\n", "")]),
    ("xmss", "verify.rs", "an overflow", [("at.saturating_add(NODE)", "at + NODE")]),
    ("hashes", "keccak.rs", "an index past the end", [
        ("while w < RATE / 8 && !rest.is_empty() {", "while w <= 25 && !rest.is_empty() {")]),
    ("hashes", "keccak.rs", "a loop without an end", [
        ("        squeeze(&lanes, now);\n        rest = later;\n", "        squeeze(&lanes, now);\n")]),
    ("hashes", "wide_keccak.rs", "an underflow", [("64u64.wrapping_sub(by)", "(64 - by)")]),
    ("hashes", "wide_keccak.rs", "an index past the end", [("        if w == WORDS {", "        if w > WORDS {")]),
    ("hashes", "wide_keccak.rs", "a loop without an end", [("        rest = after;\n", "")]),
    ("ssz", "merkle.rs", "trees of no leaves", [("        if width % 2 == 1 {\n", "        {\n")]),
    # the validator client from Izar on
    ("xmss", "sign.rs", "an index past the end", [("    while k < 2 {\n", "    while k <= 2 {\n")]),
    ("xmss", "sign.rs", "a loop without an end", [("        tries += 1;\n", "")]),
    ("xmss", "keys.rs", "a slice past the end", [
        ("let (last, nodes) = rest.split_first_chunk::<4>()?;", "let (last, nodes) = (rest.first_chunk::<4>()?, &rest[5..]);")]),
    ("vrf", "tree.rs", "a slice past the end", [
        ("let (last, nodes) = rest.split_first_chunk::<4>()?;", "let (last, nodes) = (rest.first_chunk::<4>()?, &rest[5..]);")]),
    ("vrf", "tree.rs", "an overflow", [
        ("u64::from(u32::from_le_bytes(*last)) + 1", "u64::from(u32::from_le_bytes(*last) + 1)")]),
    ("keystore", "post_quantum.rs", "a copy of another length", [
        ("        let (vrf_root, rest) = rest.split_first_chunk::<PUBLIC>()?;\n        if !rest.is_empty() {\n            return None;\n        }\n",
         "        let mut root = [0; PUBLIC];\n        root.copy_from_slice(rest);\n        let vrf_root = &root;\n")]),
    ("validator_core", "leaves.rs", "an overflow", [
        ("count.next.saturating_add(self.ahead)", "(count.next + self.ahead)")]),
    ("validator_core", "leaves.rs", "an index past the end", [
        ("if let Some((key, old)) = self.counts.entries().get(*place) {\n",
         "{\n                    let (key, old) = &self.counts.entries()[*place];\n")]),
    ("validator", "making.rs", "a slice past the end", [
        ("let Some((block, after)) = rest.split_at_checked(self.length(first, end)) else {\n                break;\n            };",
         "let (block, after) = rest.split_at(self.length(first, end));")]),
    ("validator", "making.rs", "a copy of another length", [("key.copy_from_slice(&name[8..]);", "key.copy_from_slice(&name[7..]);")]),
    ("transition", "orbit.rs", "a slice past the end", [("&rest[middle + 1..]", "&rest[middle + 2..]")]),
    ("transition", "orbit.rs", "a loop without an end", [("&rest[..middle]", "&rest[..middle + 1]")]),
    ("validator_core", "post_quantum.rs", "a copy of another length", [
        ("chain[24..].copy_from_slice(", "chain[23..].copy_from_slice(")]),
    ("store", "record.rs", "a slice past the end", [
        ("ssz.get(u32::from_le_bytes(*start) as usize..)?", "&ssz[u32::from_le_bytes(*start) as usize..]")]),
    ("transition", "post_quantum.rs", "an index past the end", [
        ("    let Some((secret, path)) = proof.split_first() else {\n        return false;\n    };\n",
         "    let (secret, path) = (&proof[0], &proof[1..]);\n")]),
    ("slasher", "files.rs", "a slice past the end", [
        ("let signature = bytes.get(..NEW_SIZE)?;", "let signature = &bytes[..NEW_SIZE];")]),
    ("pools", "signed_votes.rs", "an overflow", [("length = length.saturating_add(*size);", "length += *size;")]),
    ("bls", "fp.rs", "a shift by too much", [("let mut left = 16u32;", "let mut left = 17u32;")]),
    ("bls", "fp.rs", "an index past the end", [
        ("        while i < 16 {\n            table[i] = table[i - 1].loose_mul(self);",
         "        while i <= 16 {\n            table[i] = table[i - 1].loose_mul(self);")]),
    ("ssz", "tree.rs", "a loop without an end", [
        ("        height += 1;\n        size = size.saturating_mul(2);", "        size = size.saturating_mul(2);")]),
    ("ssz", "tree.rs", "a loop without an end", [
        ("        if next <= place {\n            break;\n        }\n        spans.push(Span {", "        spans.push(Span {")]),
    ("ssz", "tree.rs", "a shift by too much", [
        ("while start < count && depth < 62 {", "while start < count {")]),
    ("ssz", "tree.rs", "a shift by too much", [
        ("    if height >= 62 {\n        return None;\n    }\n    let width", "    let width")]),
    ("ssz", "tree.rs", "an index past the end", [
        ("while taken < rest.len() && rest[taken].start < end {", "while taken <= rest.len() && rest[taken].start < end {")]),
    ("types", "lists.rs", "a loop without an end", [
        ("                if next <= place {\n                    break;\n                }\n                roots_of(",
         "                roots_of(")]),
    ("types", "lists.rs", "an overflow", [
        ("self.items.run(place.saturating_mul(per), per)", "self.items.run(place * per, per)")]),
    ("cores", "trees.rs", "a division by zero", [
        ("match list.chunks_to_hash(s).checked_div(fewest) {", "match Some(list.chunks_to_hash(s) / fewest) {")]),
    ("cores", "trees.rs", "an overflow", [
        ("first = first.saturating_add(span.count);", "first += span.count;")]),
    ("beacon", "splitter.rs", "a division by zero", [
        ("remainder(sidecar.index, s.data_column_sidecar_subnet_count)", "sidecar.index % s.data_column_sidecar_subnet_count")]),
    ("beacon", "splitter.rs", "an index past the end", [
        ("        if self.early.len() >= MOST_EARLY && !self.early.is_empty() {\n            self.early.remove(0);\n        }\n",
         "        self.early.remove(0);\n")]),
    ("beacon", "pipe.rs", "an underflow", [
        ("self.most.saturating_sub(sending.waiting)", "(self.most - sending.waiting)")]),
    ("beacon", "pipe.rs", "a slice past the end", [
        ("        while let Some(rest) = bytes.get(written..)\n            && !rest.is_empty()\n        {\n",
         "        while written != bytes.len() {\n            let rest = &bytes[written..];\n")]),
    ("beacon", "queue.rs", "an overflow", [
        ("ringing.rings = ringing.rings.wrapping_add(1);", "ringing.rings += 1;")]),
    ("beacon", "queue.rs", "an overflow", [("[first, second.saturating_add(1)]", "[first, second + 1]")]),
]

HARMLESS = [
    ("beacon", "server.rs", "it was checked to be below the limit", [
        ("                } else {\n                    waiting = waiting.saturating_add(1);\n",
         "                } else {\n                    waiting += 1;\n")]),
    ("beacon", "chain.rs", "a place that was found is inside the list", [
        ("Some(place) if place < self.made.len() => {", "Some(place) => {")]),
    ("beacon_api", "light.rs", "a length is far below 2^64, so adding 4 can't overflow", [
        ("(ssz.len() as u64).saturating_add(4)", "ssz.len() as u64 + 4")]),
    ("bls", "signatures.rs", "both lists were checked to be as long", [
        ("while i < keys.len() && i < messages.len() {", "while i < keys.len() {")]),
    ("gossip", "blocks.rs", "it was checked to be small", [("count.saturating_add(1)", "count + 1")]),
    ("beacon", "trusted.rs", "it was checked not to be zero", [
        ("slot.checked_rem(kept).unwrap_or(0)", "(slot % kept)")]),
    ("gossip", "seen.rs", "both lists were checked to be as long", [
        ("while i < self.bits.len() && i < others.bits.len() {", "while i < self.bits.len() {")]),
    ("beacon_api", "uri.rs", "it was checked to be above zero", [
        ("missing = missing.saturating_sub(1);", "missing -= 1;")]),
    ("produce", "errand.rs", "it was checked to be later", [("from.saturating_sub(now)", "from - now")]),
    ("pools", "contents.rs", "it was checked to be above zero", [
        ("let root = step.block_root_at(slot - 1)?;", "let root = step.block_root_at(slot - 1)?;\n            let _ = 7 / slot;")]),
    ("pools", "payloads.rs", "no number is above the largest", [
        ("usize::MAX.saturating_sub(*count)", "usize::MAX - *count")]),
    ("gossip", "seen.rs", "it was checked to be below the most", [
        ("self.known_checks = self.known_checks.saturating_add(1);", "self.known_checks += 1;")]),
    ("peers", "book.rs", "the loop ends before it could be too many", [
        ("count = count.saturating_add(1);", "count += 1;")]),
    ("beacon", "builders.rs", "it was checked to be later", [
        ("let wait = HEADER_MS.min(latest.saturating_sub(now));", "let wait = HEADER_MS.min(latest - now);")]),
    ("builder", "direct.rs", "no more than 8 groups were let through", [
        ("let start = 8usize.saturating_sub(back.len());", "let start = 8 - back.len();")]),
    ("beacon", "network/udp.rs", "there are always 32 random bytes", [
        ("bytes.get(..CID_LENGTH).unwrap_or(&[])", "&bytes[..CID_LENGTH]")]),
    ("beacon", "pipe.rs", "no more is added than there is room for", [
        ("sending.waiting = sending.waiting.saturating_add(count);", "sending.waiting += count;")]),
]


def folder_of(package):
    return ("bin/" if package in ("beacon", "validator") else "crates/") + package


def open_goals(package):
    """Whether Rattle refuses the package, and the goals that it leaves open."""
    target = "//%s:%s.dev" % (folder_of(package), package)
    command = [os.environ.get("BAZEL", "bazel"), "run", "--color=no", "--curses=no"]
    result = subprocess.run(command + [target], capture_output=True, text=True, check=False)
    text = result.stdout + result.stderr
    return result.returncode != 0, re.findall(r"^    goal (\S+?)(?:, line (\d+))? :", text, re.M)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    copy = os.path.abspath(sys.argv[1])
    if os.path.dirname(copy) != os.path.dirname(here) or copy == here:
        sys.exit("FOLDER has to be another one in " + os.path.dirname(here))
    excluded = ["--exclude=.git", "--exclude=target", "--exclude=bazel-*"]
    subprocess.run(["rsync", "-a", "--delete", *excluded, here + "/", copy + "/"], check=True)
    os.chdir(copy)

    wanted = sys.argv[2:]
    changes = [(True, *fault) for fault in FAULTS] + [(False, *change) for change in HARMLESS]
    changes = [change for change in changes if not wanted or change[1] in wanted]
    for _, package, source, what, replacements in changes:
        path = "%s/src/%s" % (folder_of(package), source)
        with open(path, encoding="utf-8") as file:
            text = file.read()
        for old, new in replacements:
            if old not in text:
                sys.exit("%s has changed: there is no %r" % (path, old))
            text = text.replace(old, new, 1)
    surprises = 0
    for package in sorted({change[1] for change in changes}):
        if open_goals(package)[0]:
            surprises += 1
            print("%s has no proof even without a change" % package, flush=True)

    refused = accepted = 0
    for is_fault, package, source, what, replacements in changes:
        path = "%s/src/%s" % (folder_of(package), source)
        with open(path, encoding="utf-8") as file:
            before = file.read()
        after = before
        for old, new in replacements:
            after = after.replace(old, new, 1)
        with open(path, "w", encoding="utf-8") as file:
            file.write(after)
        fails, goals = open_goals(package)
        with open(path, "w", encoding="utf-8") as file:
            file.write(before)
        is_refused = fails and bool(goals)
        refused += is_refused
        accepted += not fails
        # A change that doesn't compile fails as well, but leaves no goal open.
        is_expected = is_refused if is_fault else not fails
        surprises += not is_expected
        places = ", ".join(name + (line and " in line " + line) for name, line in goals[:2])
        verdict = "refused " if is_refused else "broken  " if fails else "accepted"
        note = "" if is_expected else " - NOT EXPECTED"
        print("%s %s: %s%s%s" % (verdict, path, what, ": " + places if places else "", note), flush=True)
    print("%d changes: %d refused, %d accepted, %d not as expected" % (len(changes), refused, accepted, surprises))
    sys.exit(1 if surprises else 0)


if __name__ == "__main__":
    main()
