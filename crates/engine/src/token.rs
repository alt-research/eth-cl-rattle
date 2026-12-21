// The tokens that prove to an execution client that a call comes from its
// consensus client: JSON Web Tokens with HMAC-SHA256, from a secret that both
// have.

use hashes::hmac_sha256;

const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 with `-` and `_`, and without `=` at the end (RFC 4648, section 5).
fn base64url(bytes: &[u8]) -> String {
    let mut out = String::new();
    for group in 0..bytes.len().div_ceil(3) {
        let at = group.saturating_mul(3);
        let byte = |i: usize| match bytes.get(at.saturating_add(i)) {
            Some(byte) => *byte as u32,
            None => 0,
        };
        let word = byte(0) << 16 | byte(1) << 8 | byte(2);
        // A short group gives fewer letters, as if zeros followed it.
        let letters = match bytes.len().saturating_sub(at) {
            1 => 2,
            2 => 3,
            _ => 4,
        };
        let shifts: [u32; 4] = [18, 12, 6, 0];
        for shift in shifts.get(..letters).unwrap_or(&[]) {
            if let Some(letter) = LETTERS.get((word >> (*shift & 31) & 63) as usize) {
                out.push(*letter as char);
            }
        }
    }
    out
}

/// A token issued at a time, in seconds since 1970. Execution clients take one
/// that is at most a minute old or early.
pub fn token(secret: &[u8; 32], issued_at: u64) -> String {
    // {"alg":"HS256","typ":"JWT"}
    let mut text = String::from("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.");
    text.push_str(&base64url(format!("{{\"iat\":{issued_at}}}").as_bytes()));
    let mac = hmac_sha256(secret, text.as_bytes());
    text.push('.');
    text.push_str(&base64url(&mac));
    text
}
