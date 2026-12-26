// The signatures of the IETF draft "BLS Signatures", with keys in G1 and
// proofs of possession, and what Ethereum adds to them.
//
// Only what `SecretKey` does with its key takes the same steps for each key.
// The rest runs in variable time, and has no secrets.

use crate::batch::{WORTH_TOGETHER, are_in_subgroup};
use crate::curve::{Affine, Jacobian, to_affine_all};
use crate::field::Ring;
use crate::fp::Fp;
use crate::fp2::Fp2;
use crate::fr::Fr;
use crate::g1::{G1, G1Affine};
use crate::g2::{G2, G2Affine};
use crate::hash_to_g2::{hash_to_g2, hash_to_g2_affine};
use crate::limbs::read_limb;
use crate::msm::{add_up, sum, sum_of_multiples};
use crate::pairing::{PreparedG2, pairing_check};
use crate::signing::mul_secret;
use hashes::Hasher;

const SUITE: &[u8] = b"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

/// A point of G1 other than infinity.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct PublicKey {
    point: G1Affine,
}

/// What decompressing a key found, for those who keep the key's bytes as well. The bytes hold x,
/// so this is only y, half as large as the point. It is zero for bytes that are no valid key, as
/// no point of the curve has such a y: that would be a point of order two, and the curve's order is
/// odd.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct HalfKey {
    y: Fp,
}

impl HalfKey {
    pub fn of(key: &Option<PublicKey>) -> HalfKey {
        match key {
            Some(key) => HalfKey { y: key.point.y },
            None => HalfKey { y: Fp::ZERO },
        }
    }

    /// The key again, from the bytes that it was decompressed from. That takes one
    /// multiplication.
    pub fn with(&self, bytes: &[u8; 48]) -> Option<PublicKey> {
        if self.y.is_zero() {
            return None;
        }
        let mut rest = *bytes;
        rest[0] &= 0x1f;
        let x = Fp::from_bytes(&rest)?;
        Some(PublicKey {
            point: Affine { x, y: self.y },
        })
    }
}

impl PublicKey {
    /// Decompresses a key and checks it, like the draft's `KeyValidate`.
    pub fn from_bytes(bytes: &[u8; 48]) -> Option<PublicKey> {
        PublicKey::from_point(Affine::<Fp>::from_bytes(bytes)?)
    }

    /// Decompresses many keys. It gives the same as `from_bytes` for each,
    /// except that it takes a key outside G1 for a valid one less than once in
    /// 2^128 times. With many keys, each takes less than half as long.
    pub fn from_bytes_all(keys: &[[u8; 48]]) -> Vec<Option<PublicKey>> {
        let mut decoded = Vec::with_capacity(keys.len());
        let mut points = Vec::with_capacity(keys.len());
        for bytes in keys {
            let mut found = None;
            if let Some(point) = Affine::<Fp>::from_bytes_unchecked(bytes) {
                if !point.is_infinity() {
                    points.push(point);
                    found = Some(PublicKey { point });
                }
            }
            decoded.push(found);
        }
        if points.len() >= WORTH_TOGETHER && are_in_subgroup(&points) {
            return decoded;
        }
        // Few points, or some that aren't in G1.
        for key in &mut decoded {
            if let Some(found) = key {
                if !found.point.is_in_subgroup() {
                    *key = None;
                }
            }
        }
        decoded
    }

    /// A key from a point that is known to be in G1.
    fn from_point(point: G1Affine) -> Option<PublicKey> {
        if point.is_infinity() {
            None
        } else {
            Some(PublicKey { point })
        }
    }

    pub fn to_bytes(&self) -> [u8; 48] {
        self.point.to_bytes()
    }

    /// The coordinates of the key's point, x and then y, each with the highest byte
    /// first, so that `from_coordinates` can take them back.
    pub fn to_coordinates(&self) -> [u8; 96] {
        let mut out = [0u8; 96];
        let (x, y) = out.split_at_mut(48);
        x.copy_from_slice(&self.point.x.to_bytes());
        y.copy_from_slice(&self.point.y.to_bytes());
        out
    }

    /// A key from its bytes and the coordinates that `to_coordinates` gave, without the
    /// square root that decompressing takes. The point has to be on the curve, and to be
    /// compressed to `bytes`. Then it is the one point that `from_bytes` finds for them,
    /// as the bytes hold x and say which of the two roots y is.
    ///
    /// Whether the point is in G1 isn't checked. So this is only for keys that passed
    /// `from_bytes` before, such as those in a registry of validators: each of them came
    /// with a deposit whose signature was checked with it.
    pub fn from_coordinates(bytes: &[u8; 48], coordinates: &[u8; 96]) -> Option<PublicKey> {
        let (x, _) = coordinates.split_first_chunk::<48>()?;
        let (_, y) = coordinates.split_last_chunk::<48>()?;
        let point = Affine {
            x: Fp::from_bytes(x)?,
            y: Fp::from_bytes(y)?,
        };
        let four = Fp::ONE.double().double();
        let is_on_curve = point.y.square() == point.x.square().mul(&point.x).add(&four);
        if point.is_infinity() || !is_on_curve || point.to_bytes() != *bytes {
            return None;
        }
        Some(PublicKey { point })
    }

    pub fn point(&self) -> &G1Affine {
        &self.point
    }

    /// The sum of the keys. `None` if there are none, or if they add up to
    /// infinity, which no signature is valid for.
    pub fn aggregate(keys: &[PublicKey]) -> Option<PublicKey> {
        PublicKey::from_point(add_keys(keys))
    }
}

fn add_keys(keys: &[PublicKey]) -> G1Affine {
    let mut points = Vec::with_capacity(keys.len());
    for key in keys {
        points.push(key.point);
    }
    sum(&points)
}

/// A sum of public keys, which may be infinity. Whoever keeps one doesn't have
/// to add the same keys up again.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct KeySum {
    point: G1Affine,
}

impl KeySum {
    /// The sum of two sums.
    pub fn plus(&self, other: &KeySum) -> KeySum {
        KeySum {
            point: sum(&[self.point, other.point]),
        }
    }

    /// The key for all of `with` together, less all of `without`. `None` if
    /// that is infinity, which no signature is valid for.
    pub fn key(with: &[KeySum], without: &[KeySum]) -> Option<PublicKey> {
        let mut points = Vec::with_capacity(with.len().saturating_add(without.len()));
        for part in with {
            points.push(part.point);
        }
        for part in without {
            points.push(part.point.neg());
        }
        PublicKey::from_point(sum(&points))
    }
}

/// The sum of each group of keys. The groups follow each other in `keys`, and
/// group `i` has `counts[i]` of them. All groups share their inversions.
pub fn key_sums(keys: &[PublicKey], counts: &[usize]) -> Vec<KeySum> {
    let mut points = Vec::with_capacity(keys.len());
    for key in keys {
        points.push(key.point);
    }
    let mut starts = Vec::with_capacity(counts.len());
    let mut start = 0usize;
    for count in counts {
        starts.push(start);
        start = start.saturating_add(*count);
    }
    let mut left = counts.to_vec();
    add_up(&mut points, &starts, &mut left);
    let mut sums = Vec::with_capacity(counts.len());
    let mut group = 0;
    while group < counts.len() {
        let mut point = Affine::infinity();
        if counts[group] > 0 {
            if let Some(start) = starts.get(group) {
                if let Some(found) = points.get(*start) {
                    point = *found;
                }
            }
        }
        sums.push(KeySum { point });
        group += 1;
    }
    sums
}

/// A point of G2, which may be infinity.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Signature {
    point: G2Affine,
}

impl Signature {
    /// Decompresses a signature, and checks that it is in the subgroup.
    pub fn from_bytes(bytes: &[u8; 96]) -> Option<Signature> {
        let point = Affine::<Fp2>::from_bytes(bytes)?;
        Some(Signature { point })
    }

    pub fn to_bytes(&self) -> [u8; 96] {
        self.point.to_bytes()
    }

    pub fn point(&self) -> &G2Affine {
        &self.point
    }

    pub fn is_infinity(&self) -> bool {
        self.point.is_infinity()
    }

    /// The sum of the signatures, or infinity for none.
    pub fn aggregate(signatures: &[Signature]) -> Signature {
        let mut points = Vec::with_capacity(signatures.len());
        for signature in signatures {
            points.push(signature.point);
        }
        Signature {
            point: sum(&points),
        }
    }
}

/// `sign` and `public_key` take the same steps for every key, as `signing.rs`
/// says, but no proof is about time. The key stays in memory until that is
/// used for something else.
#[derive(Clone)]
pub struct SecretKey {
    scalar: Fr,
}

impl SecretKey {
    /// Reads a big-endian number, which has to be below the order of the
    /// groups and not zero.
    pub fn from_bytes(bytes: &[u8; 32]) -> Option<SecretKey> {
        let scalar = Fr::from_bytes(bytes)?;
        if scalar.is_zero() {
            None
        } else {
            Some(SecretKey { scalar })
        }
    }

    pub fn public_key(&self) -> PublicKey {
        let generator = Affine::<Fp>::generator().to_jacobian();
        PublicKey {
            point: mul_secret(&generator, &self.scalar.number()),
        }
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        let hash = hash_to_g2(message, SUITE);
        Signature {
            point: mul_secret(&hash, &self.scalar.number()),
        }
    }
}

/// Whether `e(key, hash) = e(generator, signature)` holds with the product of
/// all the left sides.
fn check(keys: &[G1Affine], hashes: &[G2Affine], signature: &G2Affine) -> bool {
    if keys.len() != hashes.len() {
        return false;
    }
    let mut prepared = Vec::with_capacity(hashes.len());
    for hash in hashes {
        prepared.push(PreparedG2::new(hash));
    }
    check_prepared(keys, &prepared, signature)
}

/// The same with the hashes ready for the pairing.
fn check_prepared(keys: &[G1Affine], prepared: &[PreparedG2], signature: &G2Affine) -> bool {
    if prepared.len() != keys.len() {
        return false;
    }
    let own = PreparedG2::new(signature);
    let mut pairs = Vec::with_capacity(prepared.len());
    let mut i = 0;
    while i < prepared.len() && i < keys.len() {
        pairs.push((keys[i], &prepared[i]));
        i += 1;
    }
    let generator = Affine::<Fp>::generator();
    pairs.push((generator.neg(), &own));
    pairing_check(&pairs)
}

/// Whether a message has this signature by this key.
pub fn verify(key: &PublicKey, message: &[u8], signature: &[u8; 96]) -> bool {
    match Signature::from_bytes(signature) {
        Some(signature) => verify_decoded(key, message, &signature),
        None => false,
    }
}

/// Like `verify`, for a signature that is already decompressed.
pub fn verify_decoded(key: &PublicKey, message: &[u8], signature: &Signature) -> bool {
    let hash = hash_to_g2_affine(message, SUITE);
    check(&[key.point], &[hash], &signature.point)
}

/// Whether the signature is an aggregate of one by each key for its own
/// message. False if there are no keys, or not as many messages.
pub fn aggregate_verify(keys: &[PublicKey], messages: &[&[u8]], signature: &[u8; 96]) -> bool {
    if keys.is_empty() || keys.len() != messages.len() {
        return false;
    }
    let signature = match Signature::from_bytes(signature) {
        Some(signature) => signature,
        None => return false,
    };
    let mut points = Vec::with_capacity(keys.len());
    let mut hashes = Vec::with_capacity(keys.len());
    let mut i = 0;
    while i < keys.len() && i < messages.len() {
        points.push(keys[i].point);
        hashes.push(hash_to_g2(messages[i], SUITE));
        i += 1;
    }
    check(&points, &to_affine_all(&hashes), &signature.point)
}

/// Whether the signature is an aggregate of one by each key for the same
/// message. False if there are no keys.
pub fn fast_aggregate_verify(keys: &[PublicKey], message: &[u8], signature: &[u8; 96]) -> bool {
    match PublicKey::aggregate(keys) {
        Some(key) => verify(&key, message, signature),
        None => false,
    }
}

/// Like `fast_aggregate_verify`, but no keys go with the signature at
/// infinity.
pub fn eth_fast_aggregate_verify(keys: &[PublicKey], message: &[u8], signature: &[u8; 96]) -> bool {
    if keys.is_empty() && *signature == Affine::<Fp2>::infinity().to_bytes() {
        return true;
    }
    fast_aggregate_verify(keys, message, signature)
}

/// Adds signatures up. `None` if there are none, or if one isn't valid.
pub fn aggregate(signatures: &[[u8; 96]]) -> Option<[u8; 96]> {
    if signatures.is_empty() {
        return None;
    }
    let mut decoded = Vec::with_capacity(signatures.len());
    for signature in signatures {
        decoded.push(Signature::from_bytes(signature)?);
    }
    Some(Signature::aggregate(&decoded).to_bytes())
}

/// Adds keys up. `None` if there are none. Unlike with
/// `PublicKey::aggregate`, the sum may be infinity.
pub fn eth_aggregate_pubkeys(keys: &[PublicKey]) -> Option<[u8; 48]> {
    if keys.is_empty() {
        None
    } else {
        Some(add_keys(keys).to_bytes())
    }
}

/// One signature of a batch.
#[derive(Clone, Copy)]
pub struct SignatureSet {
    /// The key, or the sum of the keys.
    pub key: PublicKey,
    pub message: [u8; 32],
    pub signature: Signature,
}

impl SignatureSet {
    /// The set for a signature by all of the keys. `None` if
    /// `fast_aggregate_verify` would reject it whatever the message says.
    pub fn new(
        keys: &[PublicKey],
        message: &[u8; 32],
        signature: &[u8; 96],
    ) -> Option<SignatureSet> {
        Some(SignatureSet {
            key: PublicKey::aggregate(keys)?,
            message: *message,
            signature: Signature::from_bytes(signature)?,
        })
    }

    /// The same for keys that are added up already.
    pub fn with_key(
        key: PublicKey,
        message: &[u8; 32],
        signature: &[u8; 96],
    ) -> Option<SignatureSet> {
        Some(SignatureSet {
            key,
            message: *message,
            signature: Signature::from_bytes(signature)?,
        })
    }
}

fn hash_element(hasher: &mut Hasher, a: &Fp) {
    for limb in &a.0 {
        hasher.update(&limb.to_be_bytes());
    }
}

/// Two numbers of 64 bits for each set.
///
/// They have to be such that nobody can choose the sets to fit them. There is
/// no source of randomness here, so they come from a hash of all the sets.
/// Someone may then try many sets, so a multiplier needs 128 bits and not just
/// 64.
fn multipliers(sets: &[SignatureSet]) -> Vec<(u64, u64)> {
    let mut hasher = Hasher::new();
    hasher.update(b"BLS batch");
    hasher.update(&(sets.len() as u64).to_be_bytes());
    for set in sets {
        let (key, signature) = (&set.key.point, &set.signature.point);
        hash_element(&mut hasher, &key.x);
        hash_element(&mut hasher, &key.y);
        hash_element(&mut hasher, &signature.x.c0);
        hash_element(&mut hasher, &signature.x.c1);
        hash_element(&mut hasher, &signature.y.c0);
        hash_element(&mut hasher, &signature.y.c1);
        hasher.update(&set.message);
    }
    let seed = hasher.finish();
    let mut out = Vec::with_capacity(sets.len());
    let mut i = 0;
    while i < sets.len() {
        hasher = Hasher::new();
        hasher.update(&seed);
        hasher.update(&(i as u64).to_be_bytes());
        let hash = hasher.finish();
        out.push((read_limb(&hash, 3), read_limb(&hash, 2)));
        i += 1;
    }
    out
}

/// Whether all signatures are valid, which holds if there are none. A false
/// result doesn't say which one is wrong.
///
/// Checks one random combination of the equations. With x for the curve's
/// parameter, the multiplier of a set is `low + high x^2`, so that an
/// endomorphism does half of the work. Different pairs give different
/// multipliers.
pub fn verify_batch(sets: &[SignatureSet]) -> bool {
    if sets.is_empty() {
        return true;
    }
    if sets.len() == 1 {
        let set = &sets[0];
        return verify_decoded(&set.key, &set.message, &set.signature);
    }
    let Some((messages, keys, signature)) = combine(sets) else {
        return false;
    };
    let mut hashes: Vec<G2> = Vec::with_capacity(messages.len());
    for message in &messages {
        hashes.push(hash_to_g2(message, SUITE));
    }
    check(&keys, &to_affine_all(&hashes), &signature)
}

/// Like `verify_batch`, with the hashes of messages that `hashes` keeps, which keeps
/// those of these messages for the next time.
pub fn verify_batch_kept(sets: &[SignatureSet], hashes: &mut Hashes) -> bool {
    if sets.is_empty() {
        return true;
    }
    if sets.len() == 1 {
        let set = &sets[0];
        let prepared = [hashes.prepared(&set.message)];
        return check_prepared(&[set.key.point], &prepared, &set.signature.point);
    }
    let Some((messages, keys, signature)) = combine(sets) else {
        return false;
    };
    let mut prepared = Vec::with_capacity(messages.len());
    for message in &messages {
        prepared.push(hashes.prepared(message));
    }
    check_prepared(&keys, &prepared, &signature)
}

/// The messages of the sets, and for each message the sum of the keys that signed it,
/// each times its multiplier, and the sum of all signatures times theirs. Sets with
/// the same message share a pairing that way.
fn combine(sets: &[SignatureSet]) -> Option<(Vec<[u8; 32]>, Vec<G1Affine>, G2Affine)> {
    let multipliers = multipliers(sets);
    let mut points = Vec::with_capacity(sets.len().saturating_mul(2));
    let mut scalars = Vec::with_capacity(sets.len().saturating_mul(2));
    // Sets with the same message share a pairing.
    let mut messages: Vec<[u8; 32]> = Vec::new();
    let mut keys: Vec<G1> = Vec::new();
    let mut i = 0;
    while i < sets.len() {
        let set = &sets[i];
        let (low, high) = *multipliers.get(i)?;
        points.push(set.signature.point);
        scalars.push(low as u128);
        points.push(set.signature.point.psi_squared());
        scalars.push(high as u128);

        let key = set.key.point.to_jacobian();
        let multiple = key.mul_split(low as u128, high as u128);
        let mut at = 0;
        while at < messages.len() && messages[at] != set.message {
            at += 1;
        }
        match keys.get_mut(at) {
            Some(sum) => *sum = sum.add(&multiple),
            None => {
                messages.push(set.message);
                keys.push(multiple);
            }
        }
        i += 1;
    }
    let signature: Jacobian<Fp2> = sum_of_multiples(&points, &scalars);
    Some((messages, to_affine_all(&keys), signature.to_affine()))
}

/// How many hashes of messages `Hashes` keeps. Most votes of a slot sign one
/// message, as do most signatures of the sync committee and of the payload's.
const KEPT: usize = 16;

/// The hashes of messages that were signed lately, ready for the pairing, so
/// that the next signature of the same message needn't hash it again. Each takes
/// about 20 KB.
///
/// A message that comes again keeps its place. Once all places are taken, a
/// hand goes round them and gives the next place that wasn't used since it last
/// came by to the new message. So messages that are signed only once, such as
/// those of aggregates, don't take the places of the others.
pub struct Hashes {
    messages: Vec<[u8; 32]>,
    prepared: Vec<PreparedG2>,
    /// Whether each was used since the hand last came by.
    used: Vec<bool>,
    hand: usize,
}

impl Hashes {
    pub fn new() -> Hashes {
        Hashes {
            messages: Vec::new(),
            prepared: Vec::new(),
            used: Vec::new(),
            hand: 0,
        }
    }

    /// The hash of a message, ready for the pairing, which is made and kept if it
    /// isn't kept yet.
    fn prepared(&mut self, message: &[u8; 32]) -> PreparedG2 {
        let count = self.messages.len();
        for place in 0..count {
            if self.messages.get(place) == Some(message) {
                if let Some(used) = self.used.get_mut(place) {
                    *used = true;
                }
                if let Some(prepared) = self.prepared.get(place) {
                    return prepared.clone();
                }
            }
        }
        let prepared = PreparedG2::new(&hash_to_g2_affine(message, SUITE));
        if count < KEPT {
            self.messages.push(*message);
            self.prepared.push(prepared.clone());
            self.used.push(false);
            return prepared;
        }
        // Once round at most: then no place is marked any more.
        'round: for _ in 0..KEPT {
            if self.used.get(self.hand) != Some(&true) {
                break 'round;
            }
            if let Some(used) = self.used.get_mut(self.hand) {
                *used = false;
            }
            self.hand = self.hand.saturating_add(1) % KEPT;
        }
        if let Some(kept) = self.messages.get_mut(self.hand) {
            *kept = *message;
        }
        if let Some(kept) = self.prepared.get_mut(self.hand) {
            *kept = prepared.clone();
        }
        self.hand = self.hand.saturating_add(1) % KEPT;
        prepared
    }
}

impl Default for Hashes {
    fn default() -> Hashes {
        Hashes::new()
    }
}
