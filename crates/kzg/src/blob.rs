// Commitments to whole blobs, and proofs of a blob's value at one point
// (EIP-4844).

use crate::fft::reverse_bits;
use crate::{BYTES_PER_BLOB, Error, FIELD_ELEMENTS_PER_BLOB, Setup};
use bls::{Affine, Field, Fp, Fr, G1, G1Affine, Ring, invert_all, msm, pairing_check};
use hashes::Hasher;

const CHALLENGE_DOMAIN: &[u8] = b"FSBLOBVERIFY_V1_";
const BATCH_DOMAIN: &[u8] = b"RCKZGBATCH___V1_";

/// Reads field elements of 32 bytes each, and appends them.
pub fn read_elements(bytes: &[u8], out: &mut Vec<Fr>) -> Result<(), Error> {
    let mut at = 0;
    while at + 32 <= bytes.len() {
        out.push(Fr::from_slice(&bytes[at..at + 32]).ok_or(Error::FieldElement)?);
        at += 32;
    }
    Ok(())
}

/// The blob's polynomial, by its values at the roots of unity in bit-reversed
/// order.
pub fn read_blob(blob: &[u8]) -> Result<Vec<Fr>, Error> {
    if blob.len() != BYTES_PER_BLOB {
        return Err(Error::Length);
    }
    let mut out = Vec::with_capacity(FIELD_ELEMENTS_PER_BLOB);
    read_elements(blob, &mut out)?;
    Ok(out)
}

pub fn read_element(bytes: &[u8; 32]) -> Result<Fr, Error> {
    Fr::from_bytes(bytes).ok_or(Error::FieldElement)
}

pub fn read_point(bytes: &[u8; 48]) -> Result<G1Affine, Error> {
    Affine::<Fp>::from_bytes(bytes).ok_or(Error::Point)
}

/// Reads many points, which takes less time than each on its own.
pub fn read_points(all: &[[u8; 48]]) -> Result<Vec<G1Affine>, Error> {
    Affine::<Fp>::from_bytes_all(all).ok_or(Error::Point)
}

/// The point at which a blob is checked against its commitment, as a
/// big-endian number.
pub fn compute_challenge(blob: &[u8], commitment: &[u8; 48]) -> Result<[u8; 32], Error> {
    if blob.len() != BYTES_PER_BLOB {
        return Err(Error::Length);
    }
    Ok(challenge(blob, commitment).to_bytes())
}

fn challenge(blob: &[u8], commitment: &[u8; 48]) -> Fr {
    let mut hasher = Hasher::new();
    hasher.update(CHALLENGE_DOMAIN);
    hasher.update(&(FIELD_ELEMENTS_PER_BLOB as u128).to_be_bytes());
    hasher.update(blob);
    hasher.update(commitment);
    Fr::from_hash(&hasher.finish())
}

/// One claim: the polynomial behind a commitment is y at z.
struct Claim {
    commitment: G1Affine,
    z: Fr,
    y: Fr,
    proof: G1Affine,
}

impl Setup {
    /// The root of unity that goes with element `i` of a blob.
    fn blob_root(&self, i: usize) -> Fr {
        self.roots.power(reverse_bits(i, 12).wrapping_mul(2))
    }

    /// `1 / (z - root)` for each root in a blob's order, and zero for z.
    fn inverse_distances(&self, z: &Fr) -> Vec<Fr> {
        let mut out = Vec::with_capacity(FIELD_ELEMENTS_PER_BLOB);
        let mut i = 0;
        while i < FIELD_ELEMENTS_PER_BLOB {
            out.push(z.sub(&self.blob_root(i)));
            i += 1;
        }
        invert_all(&mut out);
        out
    }

    /// The polynomial's value at z, by the barycentric formula.
    fn evaluate(&self, polynomial: &[Fr], z: &Fr, inverses: &[Fr]) -> Fr {
        let mut sum = Fr::ZERO;
        let mut i = 0;
        while i < polynomial.len() && i < inverses.len() {
            if inverses[i].is_zero() {
                return polynomial[i];
            }
            let part = polynomial[i].mul(&self.blob_root(i));
            sum = sum.add(&part.mul(&inverses[i]));
            i += 1;
        }
        let count = Fr::from_u64(polynomial.len() as u64);
        let mut power = *z;
        i = 1;
        while i < polynomial.len() {
            power = power.square();
            i = i.saturating_mul(2);
        }
        sum.mul(&power.sub(&Fr::ONE)).mul(&count.invert())
    }

    /// The proof for a polynomial's value at z, and that value.
    fn prove(&self, polynomial: &[Fr], z: &Fr) -> ([u8; 48], Fr) {
        let inverses = self.inverse_distances(z);
        let y = self.evaluate(polynomial, z, &inverses);
        // `(p(root) - y) / (root - z)`, for each root.
        let mut quotient = Vec::with_capacity(polynomial.len());
        let mut at_z = polynomial.len();
        let mut i = 0;
        while i < polynomial.len() && i < inverses.len() {
            if inverses[i].is_zero() {
                at_z = i;
            }
            quotient.push(y.sub(&polynomial[i]).mul(&inverses[i]));
            i += 1;
        }
        if at_z < polynomial.len() {
            // That would divide by zero at z itself. The value there is minus
            // the sum of all others, each times `root / z`.
            let mut sum = Fr::ZERO;
            i = 0;
            while i < quotient.len() {
                sum = sum.sub(&quotient[i].mul(&self.blob_root(i)));
                i += 1;
            }
            if let Some(value) = quotient.get_mut(at_z) {
                *value = sum.mul(&z.invert());
            }
        }
        let proof = msm(&self.lagrange, &quotient).to_affine();
        (proof.to_bytes(), y)
    }

    /// The commitment to a blob.
    pub fn blob_to_kzg_commitment(&self, blob: &[u8]) -> Result<[u8; 48], Error> {
        let polynomial = read_blob(blob)?;
        Ok(msm(&self.lagrange, &polynomial).to_affine().to_bytes())
    }

    /// A proof of the blob's value at z, and the value.
    pub fn compute_kzg_proof(
        &self,
        blob: &[u8],
        z: &[u8; 32],
    ) -> Result<([u8; 48], [u8; 32]), Error> {
        let polynomial = read_blob(blob)?;
        let (proof, y) = self.prove(&polynomial, &read_element(z)?);
        Ok((proof, y.to_bytes()))
    }

    /// A proof that the commitment belongs to the blob. The commitment isn't
    /// compared with the blob's own, so a wrong one gives a wrong proof.
    pub fn compute_blob_kzg_proof(
        &self,
        blob: &[u8],
        commitment: &[u8; 48],
    ) -> Result<[u8; 48], Error> {
        read_point(commitment)?;
        let polynomial = read_blob(blob)?;
        Ok(self.prove(&polynomial, &challenge(blob, commitment)).0)
    }

    /// Whether the polynomial behind a commitment is y at z.
    pub fn verify_kzg_proof(
        &self,
        commitment: &[u8; 48],
        z: &[u8; 32],
        y: &[u8; 32],
        proof: &[u8; 48],
    ) -> Result<bool, Error> {
        Ok(self.check(&Claim {
            commitment: read_point(commitment)?,
            z: read_element(z)?,
            y: read_element(y)?,
            proof: read_point(proof)?,
        }))
    }

    /// Checks `e(commitment - y, 1) = e(proof, s - z)`, with z moved to the
    /// left so that the points of G2 are always the same.
    fn check(&self, claim: &Claim) -> bool {
        let generator = Affine::<Fp>::generator().to_jacobian();
        let left = claim
            .proof
            .to_jacobian()
            .mul_fr(&claim.z)
            .add(&generator.mul_fr(&claim.y).neg())
            .add_affine(&claim.commitment);
        self.check_sides(&left, &claim.proof)
    }

    /// Whether `e(left, 1) = e(proof, s)`.
    fn check_sides(&self, left: &G1, proof: &G1Affine) -> bool {
        pairing_check(&[(left.to_affine(), &self.minus_one), (*proof, &self.s)])
    }

    fn read_claim(
        &self,
        blob: &[u8],
        commitment: &[u8; 48],
        proof: &[u8; 48],
    ) -> Result<Claim, Error> {
        let point = read_point(commitment)?;
        let proof = read_point(proof)?;
        let polynomial = read_blob(blob)?;
        let z = challenge(blob, commitment);
        let y = self.evaluate(&polynomial, &z, &self.inverse_distances(&z));
        Ok(Claim {
            commitment: point,
            z,
            y,
            proof,
        })
    }

    /// Whether a commitment belongs to a blob.
    pub fn verify_blob_kzg_proof(
        &self,
        blob: &[u8],
        commitment: &[u8; 48],
        proof: &[u8; 48],
    ) -> Result<bool, Error> {
        Ok(self.check(&self.read_claim(blob, commitment, proof)?))
    }

    /// Whether each commitment belongs to its blob, which holds if there are
    /// none.
    pub fn verify_blob_kzg_proof_batch(
        &self,
        blobs: &[&[u8]],
        commitments: &[[u8; 48]],
        proofs: &[[u8; 48]],
    ) -> Result<bool, Error> {
        if blobs.len() != commitments.len() || blobs.len() != proofs.len() {
            return Err(Error::Length);
        }
        let mut claims = Vec::with_capacity(blobs.len());
        let mut hasher = Hasher::new();
        hasher.update(BATCH_DOMAIN);
        hasher.update(&(FIELD_ELEMENTS_PER_BLOB as u64).to_be_bytes());
        hasher.update(&(blobs.len() as u64).to_be_bytes());
        let mut i = 0;
        while i < blobs.len() {
            let claim = self.read_claim(blobs[i], &commitments[i], &proofs[i])?;
            hasher.update(&commitments[i]);
            hasher.update(&claim.z.to_bytes());
            hasher.update(&claim.y.to_bytes());
            hasher.update(&proofs[i]);
            claims.push(claim);
            i += 1;
        }
        if claims.len() == 1 {
            return Ok(self.check(&claims[0]));
        }
        Ok(self.check_all(&claims, &Fr::from_hash(&hasher.finish())))
    }

    /// Checks the sum of all equations, each times another power of `ratio`.
    fn check_all(&self, claims: &[Claim], ratio: &Fr) -> bool {
        let mut powers = Vec::with_capacity(claims.len());
        let mut proofs = Vec::with_capacity(claims.len());
        let mut points = Vec::with_capacity(claims.len().saturating_mul(2).saturating_add(1));
        let mut scalars = Vec::with_capacity(claims.len().saturating_mul(2).saturating_add(1));
        let mut power = Fr::ONE;
        let mut y_sum = Fr::ZERO;
        for claim in claims {
            powers.push(power);
            proofs.push(claim.proof);
            points.push(claim.commitment);
            scalars.push(power);
            points.push(claim.proof);
            scalars.push(power.mul(&claim.z));
            y_sum = y_sum.add(&power.mul(&claim.y));
            power = power.mul(ratio);
        }
        points.push(Affine::<Fp>::generator());
        scalars.push(y_sum.neg());
        let left = msm(&points, &scalars);
        self.check_sides(&left, &msm(&proofs, &powers).to_affine())
    }
}
