//! Random identifiers and bearer secrets.
//!
//! Every secret this service hands out — a session, a sign-in code, an invite
//! link — is 256 random bits, and only its SHA-256 is stored. That is enough
//! for secrets nobody chose: there is nothing to guess, so no slow hash is
//! needed, and a copy of the database (there is one an hour) signs nobody in.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest as _, Sha256};

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    bytes
}

/// A new bearer secret, safe in a URL and a cookie.
pub fn token() -> String {
    URL_SAFE_NO_PAD.encode(random::<32>())
}

/// A new identifier. Random rather than sequential: apps file their data under
/// an account's id, so after restoring an old backup a sequence would hand a
/// new person an id that already owns somebody else's data.
pub fn id() -> String {
    hex::encode(random::<16>())
}

/// What is stored in place of a secret.
pub fn hash(secret: &str) -> String {
    hex::encode(Sha256::digest(secret.as_bytes()))
}

/// The PKCE S256 challenge for a verifier.
pub fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}
