// BLS signatures over the curve BLS12-381.

mod batch;
mod constants;
mod curve;
mod field;
mod fp;
mod fp12;
mod fp2;
mod fp6;
mod fr;
mod g1;
mod g2;
mod hash_to_g2;
mod invert;
mod limbs;
mod msm;
mod pairing;
mod signatures;
mod signing;

pub use curve::{Affine, Jacobian, to_affine_all};
pub use field::{Field, Ring, invert_all};
pub use fp::Fp;
pub use fp2::Fp2;
pub use fp12::Fp12;
pub use fr::Fr;
pub use g1::{G1, G1Affine};
pub use g2::{G2, G2Affine};
pub use hash_to_g2::{hash_to_g2, hash_to_g2_affine};
pub use msm::{halves, msm, sum, sum_of_multiples, sums_of_multiples, with_images};
pub use pairing::{PreparedG2, pairing_check, pairing_product};
pub use signatures::{
    HalfKey, Hashes, KeySum, PublicKey, SecretKey, Signature, SignatureSet, aggregate,
    aggregate_verify, eth_aggregate_pubkeys, eth_fast_aggregate_verify, fast_aggregate_verify,
    key_sums, verify, verify_batch, verify_batch_kept, verify_decoded,
};

#[cfg(test)]
mod tests;
